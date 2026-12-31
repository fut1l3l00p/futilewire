use std::path::Path;

use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui, vec2};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{BtReport, Hc22000Kind, WifiEncryption, WifiReport, render_hc22000};
use futilewire_tshark::{TsharkBridge, TsharkStatus};

use crate::theme::ThemeTokens;

const WIFI_TABLE_CLIENT_CAP: usize = 200;
const WIFI_TABLE_DEAUTH_CAP: usize = 200;
const WIFI_TABLE_HC22000_CAP: usize = 100;
const BT_TABLE_ATT_CAP: usize = 200;
const BT_TABLE_DEVICE_CAP: usize = 200;
const BT_TABLE_HID_CAP: usize = 50;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WirelessSubTab {
    Wifi,
    Bluetooth,
}

pub enum WirelessAction {
    JumpPacket(u32),
    ApplyFilter(String),
    Rescan,
    ExportHc22000(String),
    DecryptWifiAndOpen { wpa_pwds: Vec<String> },
    EnrichBluetoothTshark,
    SendToDecode(String),
    QuarantineObex(usize),
    ExportObex(usize),
}

pub struct WirelessUiState {
    pub sub_tab: WirelessSubTab,
    pub wifi_search: String,
    pub bt_search: String,
    pub wpa_pwd_input: String,
    pub selected_att_idx: Option<usize>,
    pub selected_rfcomm_idx: Option<usize>,
    pub selected_obex_idx: Option<usize>,
    pub status_msg: Option<(String, bool)>,
    pub decrypting: bool,
    pub enriching_bt: bool,
    pub(crate) wifi_cache: WifiFilterCache,
    pub(crate) bt_cache: BtFilterCache,
}

impl Default for WirelessUiState {
    fn default() -> Self {
        Self {
            sub_tab: WirelessSubTab::Wifi,
            wifi_search: String::new(),
            bt_search: String::new(),
            wpa_pwd_input: String::new(),
            selected_att_idx: None,
            selected_rfcomm_idx: None,
            selected_obex_idx: None,
            status_msg: None,
            decrypting: false,
            enriching_bt: false,
            wifi_cache: WifiFilterCache::default(),
            bt_cache: BtFilterCache::default(),
        }
    }
}

impl WirelessUiState {
    pub fn reset_for_new_capture(&mut self, has_wifi: bool, has_bt: bool) {
        self.wpa_pwd_input.clear();
        self.wifi_search.clear();
        self.bt_search.clear();
        self.selected_att_idx = None;
        self.selected_rfcomm_idx = None;
        self.selected_obex_idx = None;
        self.status_msg = None;
        self.decrypting = false;
        self.enriching_bt = false;
        self.wifi_cache.clear();
        self.bt_cache.clear();
        if has_bt && !has_wifi {
            self.sub_tab = WirelessSubTab::Bluetooth;
        } else {
            self.sub_tab = WirelessSubTab::Wifi;
        }
    }
}

fn clean_ui(text: &str) -> String {
    futilewire_core::sanitize_terminal_inline(text)
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn mix_fingerprint(hash: &mut u64, value: u64) {
    *hash ^= value;
    *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
}

fn wifi_report_fingerprint(report: &WifiReport) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for value in [
        std::ptr::from_ref(report) as usize as u64,
        report.total_wifi_packets,
        report.mgmt_packets,
        report.ctrl_packets,
        report.data_packets,
        report.eapol_packets,
        report.protected_data_packets,
        report.fcs_stripped_packets,
        report.total_deauth_frames,
        report.aps.len() as u64,
        report.clients.len() as u64,
        report.rogue_aps.len() as u64,
        report.deauth_events.len() as u64,
        report.hc22000_entries.len() as u64,
        u64::from(report.aps_truncated),
        u64::from(report.clients_truncated),
        u64::from(report.deauth_truncated),
        u64::from(report.hc22000_truncated),
        u64::from(report.cancelled),
        report.read_errors,
    ] {
        mix_fingerprint(&mut h, value);
    }
    h
}

fn bt_report_fingerprint(report: &BtReport) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for value in [
        std::ptr::from_ref(report) as usize as u64,
        report.total_bt_packets,
        report.hci_cmd_packets,
        report.hci_event_packets,
        report.hci_acl_packets,
        report.hci_sco_packets,
        report.l2cap_packets,
        report.att_packets,
        report.rfcomm_packets,
        report.obex_packets,
        report.hid_packets,
        report.devices.len() as u64,
        report.adv_reports.len() as u64,
        report.att_handles.len() as u64,
        report.rfcomm_channels.len() as u64,
        report.obex_files.len() as u64,
        report.hid_reports.len() as u64,
        report.notes.len() as u64,
        u64::from(report.devices_truncated),
        u64::from(report.adv_truncated),
        u64::from(report.att_truncated),
        u64::from(report.rfcomm_truncated),
        u64::from(report.obex_truncated),
        u64::from(report.hid_truncated),
        u64::from(report.tshark_enriched),
        u64::from(report.cancelled),
        report.read_errors,
    ] {
        mix_fingerprint(&mut h, value);
    }
    h
}

#[derive(Default)]
pub(crate) struct WifiFilterCache {
    valid: bool,
    search: String,
    fingerprint: u64,
    rogue_aps: Vec<usize>,
    aps: Vec<usize>,
    clients: Vec<usize>,
    client_matches: usize,
    deauth_events: Vec<usize>,
    deauth_matches: usize,
    hc22000: Vec<usize>,
    hc22000_matches: usize,
}

impl WifiFilterCache {
    fn clear(&mut self) {
        self.valid = false;
        self.search.clear();
        self.fingerprint = 0;
        self.rogue_aps.clear();
        self.aps.clear();
        self.clients.clear();
        self.client_matches = 0;
        self.deauth_events.clear();
        self.deauth_matches = 0;
        self.hc22000.clear();
        self.hc22000_matches = 0;
    }

    fn ensure(&mut self, search: &str, report: &WifiReport) {
        let fingerprint = wifi_report_fingerprint(report);
        if self.valid && self.search == search && self.fingerprint == fingerprint {
            return;
        }
        let needle = search.trim().to_ascii_lowercase();

        self.rogue_aps.clear();
        for (idx, alert) in report.rogue_aps.iter().enumerate() {
            if needle.is_empty()
                || contains_ascii_ci(&alert.ssid, &needle)
                || contains_ascii_ci(&alert.severity, &needle)
                || alert.bssids.iter().any(|b| contains_ascii_ci(b, &needle))
            {
                self.rogue_aps.push(idx);
            }
        }

        self.aps.clear();
        for (idx, ap) in report.aps.iter().enumerate() {
            if needle.is_empty()
                || contains_ascii_ci(&ap.bssid, &needle)
                || contains_ascii_ci(&ap.ssid, &needle)
            {
                self.aps.push(idx);
            }
        }

        self.clients.clear();
        self.client_matches = 0;
        for (idx, client) in report.clients.iter().enumerate() {
            let matched = needle.is_empty()
                || contains_ascii_ci(&client.mac, &needle)
                || client
                    .associated_bssids
                    .iter()
                    .any(|b| contains_ascii_ci(b, &needle))
                || client
                    .probed_ssids
                    .iter()
                    .any(|s| contains_ascii_ci(s, &needle));
            if matched {
                self.client_matches += 1;
                if self.clients.len() < WIFI_TABLE_CLIENT_CAP {
                    self.clients.push(idx);
                }
            }
        }

        self.deauth_events.clear();
        self.deauth_matches = 0;
        for (idx, ev) in report.deauth_events.iter().enumerate() {
            let kind = if ev.is_disassoc { "disassoc" } else { "deauth" };
            let matched = needle.is_empty()
                || contains_ascii_ci(&ev.bssid, &needle)
                || contains_ascii_ci(&ev.src_mac, &needle)
                || contains_ascii_ci(&ev.dst_mac, &needle)
                || contains_ascii_ci(kind, &needle);
            if matched {
                self.deauth_matches += 1;
                if self.deauth_events.len() < WIFI_TABLE_DEAUTH_CAP {
                    self.deauth_events.push(idx);
                }
            }
        }

        self.hc22000.clear();
        self.hc22000_matches = 0;
        for (idx, entry) in report.hc22000_entries.iter().enumerate() {
            let kind = match entry.kind {
                Hc22000Kind::Pmkid => "pmkid",
                Hc22000Kind::EapolHandshake => "eapol",
            };
            let matched = needle.is_empty()
                || contains_ascii_ci(&entry.ssid, &needle)
                || contains_ascii_ci(&entry.bssid, &needle)
                || contains_ascii_ci(&entry.sta_mac, &needle)
                || contains_ascii_ci(kind, &needle);
            if matched {
                self.hc22000_matches += 1;
                if self.hc22000.len() < WIFI_TABLE_HC22000_CAP {
                    self.hc22000.push(idx);
                }
            }
        }

        self.search.clear();
        self.search.push_str(search);
        self.fingerprint = fingerprint;
        self.valid = true;
    }
}

#[derive(Default)]
pub(crate) struct BtFilterCache {
    valid: bool,
    search: String,
    fingerprint: u64,
    obex_files: Vec<usize>,
    att_handles: Vec<usize>,
    att_matches: usize,
    rfcomm_channels: Vec<usize>,
    devices: Vec<usize>,
    device_matches: usize,
    hid_reports: Vec<usize>,
    hid_matches: usize,
}

impl BtFilterCache {
    fn clear(&mut self) {
        self.valid = false;
        self.search.clear();
        self.fingerprint = 0;
        self.obex_files.clear();
        self.att_handles.clear();
        self.att_matches = 0;
        self.rfcomm_channels.clear();
        self.devices.clear();
        self.device_matches = 0;
        self.hid_reports.clear();
        self.hid_matches = 0;
    }

    fn ensure(&mut self, search: &str, report: &BtReport) {
        let fingerprint = bt_report_fingerprint(report);
        if self.valid && self.search == search && self.fingerprint == fingerprint {
            return;
        }
        let needle = search.trim().to_ascii_lowercase();

        self.obex_files.clear();
        for (idx, f) in report.obex_files.iter().enumerate() {
            if needle.is_empty()
                || contains_ascii_ci(&f.artifact.filename, &needle)
                || contains_ascii_ci(&f.artifact.sha256, &needle)
                || contains_ascii_ci(&f.source_proto, &needle)
            {
                self.obex_files.push(idx);
            }
        }

        self.att_handles.clear();
        self.att_matches = 0;
        for (idx, h) in report.att_handles.iter().enumerate() {
            let handle_hex = format!("0x{:04x}", h.att_handle);
            let conn_hex = format!("0x{:04x}", h.conn_handle);
            let matched = needle.is_empty()
                || contains_ascii_ci(&handle_hex, &needle)
                || contains_ascii_ci(&conn_hex, &needle)
                || contains_ascii_ci(&h.att_handle.to_string(), &needle)
                || contains_ascii_ci(h.peer_addr.as_deref().unwrap_or(""), &needle)
                || contains_ascii_ci(&h.ascii_preview, &needle)
                || contains_ascii_ci(&h.sample_hex, &needle);
            if matched {
                self.att_matches += 1;
                if self.att_handles.len() < BT_TABLE_ATT_CAP {
                    self.att_handles.push(idx);
                }
            }
        }

        self.rfcomm_channels.clear();
        for (idx, ch) in report.rfcomm_channels.iter().enumerate() {
            let conn_hex = format!("0x{:04x}", ch.conn_handle);
            let matched = needle.is_empty()
                || contains_ascii_ci(&conn_hex, &needle)
                || contains_ascii_ci(&ch.dlci.to_string(), &needle)
                || contains_ascii_ci(ch.peer_addr.as_deref().unwrap_or(""), &needle)
                || contains_ascii_ci(&ch.ascii_preview, &needle)
                || contains_ascii_ci(&ch.sample_hex, &needle);
            if matched {
                self.rfcomm_channels.push(idx);
            }
        }

        self.devices.clear();
        self.device_matches = 0;
        for (idx, d) in report.devices.iter().enumerate() {
            let matched = needle.is_empty()
                || contains_ascii_ci(&d.address, &needle)
                || contains_ascii_ci(d.name.as_deref().unwrap_or(""), &needle)
                || d.service_uuids
                    .iter()
                    .any(|u| contains_ascii_ci(u, &needle))
                || d.manufacturer_ids
                    .iter()
                    .any(|m| contains_ascii_ci(m, &needle));
            if matched {
                self.device_matches += 1;
                if self.devices.len() < BT_TABLE_DEVICE_CAP {
                    self.devices.push(idx);
                }
            }
        }

        self.hid_reports.clear();
        self.hid_matches = 0;
        for (idx, r) in report.hid_reports.iter().enumerate() {
            let conn_hex = format!("0x{:04x}", r.conn_handle);
            let matched = needle.is_empty()
                || contains_ascii_ci(&r.source, &needle)
                || contains_ascii_ci(&r.data_hex, &needle)
                || contains_ascii_ci(&conn_hex, &needle)
                || contains_ascii_ci(&r.packet_number.to_string(), &needle);
            if matched {
                self.hid_matches += 1;
                if self.hid_reports.len() < BT_TABLE_HID_CAP {
                    self.hid_reports.push(idx);
                }
            }
        }

        self.search.clear();
        self.search.push_str(search);
        self.fingerprint = fingerprint;
        self.valid = true;
    }
}

/// Safely export `.hc22000` content (FW-23): refuse writes inside the original
/// capture directory tree, reject symlink/reparse targets, publish atomically
/// via a same-directory temp file without overwriting, and mark the result
/// read-only via a no-follow handle.
#[allow(dead_code)]
pub fn export_hc22000_safe(
    capture_path: &Path,
    out_path: &Path,
    content: &str,
) -> Result<(), String> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    let out_dir = out_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    futilewire_core::fs_safe::validate_ancestors_real_dirs(out_dir, ".hc22000 导出目录")
        .map_err(|err| err.to_string())?;
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir()
            {
                return Err("安全拒绝：.hc22000 导出目录为符号链接、重解析点或非目录".to_string());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(out_dir)
                .map_err(|err| format!("创建 .hc22000 导出目录失败：{err}"))?;
            futilewire_core::fs_safe::validate_ancestors_real_dirs(out_dir, ".hc22000 导出目录")
                .map_err(|err| err.to_string())?;
            let meta = std::fs::symlink_metadata(out_dir)
                .map_err(|err| format!("检查 .hc22000 导出目录失败：{err}"))?;
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir()
            {
                return Err("安全拒绝：.hc22000 导出目录为符号链接、重解析点或非目录".to_string());
            }
        }
        Err(err) => return Err(format!("检查 .hc22000 导出目录失败：{err}")),
    }
    if futilewire_core::extract::try_is_inside_capture_tree(capture_path, out_dir).unwrap_or(true) {
        return Err("安全拒绝：禁止将 .hc22000 导出至原始抓包文件所在目录及其子目录内".to_string());
    }
    futilewire_core::fs_safe::validate_ancestors_real_dirs(out_path, ".hc22000 导出文件")
        .map_err(|err| err.to_string())?;
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_file()
            {
                return Err("安全拒绝：禁止覆盖符号链接、重解析点或目录".to_string());
            }
            return Err("安全拒绝：目标文件已存在（禁止覆盖）".to_string());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("检查 .hc22000 目标文件失败：{err}")),
    }

    static HC22000_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);
    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let serial = HC22000_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = out_dir.join(format!(
            ".futilewire_hc22000.tmp.{}.{}.{}",
            std::process::id(),
            nanos,
            serial
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                tmp_path = Some(candidate);
                tmp_file = Some(file);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("创建 .hc22000 临时文件失败：{err}")),
        }
    }
    let Some(tmp_path) = tmp_path else {
        return Err("无法创建唯一的 .hc22000 临时文件".to_string());
    };
    let cleanup_tmp = |path: &Path| {
        let _ = std::fs::remove_file(path);
    };
    let write_res = match tmp_file {
        Some(mut file) => file
            .write_all(content.as_bytes())
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all()),
        None => Err(std::io::Error::other("临时文件句柄缺失")),
    };
    if let Err(err) = write_res {
        cleanup_tmp(&tmp_path);
        return Err(format!("写入 .hc22000 临时文件失败：{err}"));
    }
    if let Err(err) = futilewire_core::fs_safe::commit_temp_file_no_overwrite(&tmp_path, out_path) {
        cleanup_tmp(&tmp_path);
        return Err(if err.kind() == std::io::ErrorKind::AlreadyExists {
            "安全拒绝：目标文件已存在（禁止覆盖）".to_string()
        } else {
            format!("原子提交 .hc22000 失败：{err}")
        });
    }
    if let Err(err) = futilewire_core::fs_safe::set_path_readonly_no_follow_checked(out_path) {
        let _ = std::fs::remove_file(out_path);
        return Err(format!("设置 .hc22000 只读属性失败：{err}"));
    }
    Ok(())
}

fn parse_wpa_pwd_entries(input: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            if ch == ';' || ch == '\\' {
                current.push(ch);
            } else {
                current.push('\\');
                current.push(ch);
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ';' {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                entries.push(trimmed.to_string());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        entries.push(trimmed.to_string());
    }
    entries
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn enc_label(enc: &WifiEncryption) -> &'static str {
    match enc {
        WifiEncryption::Open => "Open",
        WifiEncryption::Wep => "WEP",
        WifiEncryption::Wpa => "WPA",
        WifiEncryption::Wpa2 => "WPA2",
        WifiEncryption::Wpa3 => "WPA3",
        WifiEncryption::Wpa2Wpa3 => "WPA2/WPA3",
        WifiEncryption::Unknown => "未知",
    }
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

fn short_sha256_prefix(s: &str) -> &str {
    if s.len() <= 12 {
        return s;
    }
    let mut end = 12;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn fmt_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn show_wireless_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    wifi: &WifiReport,
    bt: &BtReport,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;
    let tshark_ok = matches!(tshark.status(), TsharkStatus::Available(_));

    // Top summary bar & sub-tabs
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("无线专项")
                    .size(16.0)
                    .strong()
                    .color(t.text_primary),
            );
            ui.separator();
            ui.selectable_value(
                &mut state.sub_tab,
                WirelessSubTab::Wifi,
                format!("WiFi 802.11 ({})", wifi.total_wifi_packets),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                WirelessSubTab::Bluetooth,
                format!("蓝牙 / BLE ({})", bt.total_bt_packets),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!scanning, egui::Button::new("重新扫描"))
                    .clicked()
                {
                    action = Some(WirelessAction::Rescan);
                }
                if scanning {
                    ui.spinner();
                    ui.label(RichText::new("扫描中...").size(12.0).color(t.text_muted));
                }
                let badge = if tshark_ok {
                    ("tshark 增强就绪", t.ok)
                } else {
                    ("纯 Rust 模式", t.text_muted)
                };
                ui.label(RichText::new(badge.0).size(11.5).color(badge.1));
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            stat_pill(ui, t, "WiFi AP", wifi.aps.len().to_string(), t.primary);
            stat_pill(
                ui,
                t,
                "WiFi 客户端",
                wifi.clients.len().to_string(),
                t.text_primary,
            );
            stat_pill(
                ui,
                t,
                "伪 AP 预警",
                wifi.rogue_aps.len().to_string(),
                if wifi.rogue_aps.is_empty() {
                    t.text_muted
                } else {
                    t.err
                },
            );
            stat_pill(
                ui,
                t,
                "Deauth/Disassoc",
                wifi.total_deauth_frames.to_string(),
                if wifi.total_deauth_frames == 0 {
                    t.text_muted
                } else {
                    t.warn
                },
            );
            stat_pill(
                ui,
                t,
                "hc22000 行",
                wifi.hc22000_entries.len().to_string(),
                if wifi.hc22000_entries.is_empty() {
                    t.text_muted
                } else {
                    t.ok
                },
            );
            stat_pill(ui, t, "蓝牙设备", bt.devices.len().to_string(), t.primary);
            stat_pill(
                ui,
                t,
                "ATT Handle",
                bt.att_handles.len().to_string(),
                t.text_primary,
            );
            stat_pill(
                ui,
                t,
                "OBEX 文件",
                bt.obex_files.len().to_string(),
                if bt.obex_files.is_empty() {
                    t.text_muted
                } else {
                    t.ok
                },
            );
        });

        if let Some((msg, is_err)) = &state.status_msg {
            ui.add_space(6.0);
            let color = if *is_err { t.err } else { t.ok };
            ui.label(RichText::new(clean_ui(msg)).size(12.0).color(color));
        }
    });

    ui.add_space(8.0);

    match state.sub_tab {
        WirelessSubTab::Wifi => {
            if let Some(a) = show_wifi_subtab(ui, t, wifi, tshark_ok, state) {
                action = Some(a);
            }
        }
        WirelessSubTab::Bluetooth => {
            if let Some(a) = show_bt_subtab(ui, t, bt, tshark_ok, scanning, state) {
                action = Some(a);
            }
        }
    }

    action
}

fn show_wifi_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    wifi: &WifiReport,
    tshark_ok: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;

    ScrollArea::vertical()
        .id_salt("wireless_wifi_scroll")
        .show(ui, |ui| {
            if wifi.total_wifi_packets == 0 {
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "当前抓包未检测到 IEEE 802.11 / Radiotap 帧（link_type 105 / 127）。",
                        )
                        .color(t.text_muted),
                    );
                });
                return;
            }

            // Toolbar: search + wpa-pwd decrypt + hc22000 export
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("wpa-pwd 解密回灌:").size(12.5).strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wpa_pwd_input)
                            .password(true)
                            .hint_text("pass 或 pass:ssid（多组用 ; 分隔，字面分号写作 \\;）")
                            .desired_width(260.0),
                    );
                    let btn = ui.add_enabled(
                        tshark_ok && !state.decrypting && !state.wpa_pwd_input.trim().is_empty(),
                        egui::Button::new(if state.decrypting {
                            "解密中..."
                        } else {
                            "解密并重新打开"
                        }),
                    );
                    if btn.clicked() {
                        let pwds = parse_wpa_pwd_entries(&state.wpa_pwd_input);
                        state.wpa_pwd_input.clear();
                        if !pwds.is_empty() {
                            action = Some(WirelessAction::DecryptWifiAndOpen { wpa_pwds: pwds });
                        } else {
                            state.status_msg =
                                Some(("请输入有效的非空 wpa-pwd 密钥".to_string(), true));
                        }
                    }
                    if !tshark_ok {
                        ui.label(
                            RichText::new("（需本机 tshark）")
                                .size(11.5)
                                .color(t.text_muted),
                        );
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            !wifi.hc22000_entries.is_empty(),
                            egui::Button::new("导出 .hc22000"),
                        )
                        .clicked()
                    {
                        action = Some(WirelessAction::ExportHc22000(render_hc22000(wifi)));
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!(
                    "管理帧 {} · 控制帧 {} · 数据帧 {} · EAPOL {} · 加密数据 {} · 已剥离FCS {}",
                    wifi.mgmt_packets,
                    wifi.ctrl_packets,
                    wifi.data_packets,
                    wifi.eapol_packets,
                    wifi.protected_data_packets,
                    wifi.fcs_stripped_packets
                ))
                .size(11.5)
                .color(t.text_muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.wifi_search)
                                .hint_text("过滤 SSID / BSSID / MAC")
                                .desired_width(180.0),
                        );
                    });
                });
                if wifi.aps_truncated
                    || wifi.clients_truncated
                    || wifi.deauth_truncated
                    || wifi.hc22000_truncated
                {
                    let mut parts = Vec::new();
                    if wifi.aps_truncated {
                        parts.push("AP");
                    }
                    if wifi.clients_truncated {
                        parts.push("客户端");
                    }
                    if wifi.deauth_truncated {
                        parts.push("Deauth");
                    }
                    if wifi.hc22000_truncated {
                        parts.push("hc22000");
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("⚠ 已达上限截断：{}", parts.join("、")))
                            .size(11.5)
                            .color(t.warn),
                    );
                }
            });

            ui.add_space(8.0);

            state.wifi_cache.ensure(&state.wifi_search, wifi);
            let search_active = !state.wifi_search.trim().is_empty();
            let rogue_indices = &state.wifi_cache.rogue_aps;
            let ap_indices = &state.wifi_cache.aps;
            let hc_indices = &state.wifi_cache.hc22000;
            let hc_matches = state.wifi_cache.hc22000_matches;
            let client_indices = &state.wifi_cache.clients;
            let client_matches = state.wifi_cache.client_matches;
            let deauth_indices = &state.wifi_cache.deauth_events;
            let deauth_matches = state.wifi_cache.deauth_matches;

            // Rogue AP alerts
            if !wifi.rogue_aps.is_empty() {
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new("同名多 BSSID（伪 AP）预警")
                            .size(13.5)
                            .strong()
                            .color(t.err),
                    );
                    if rogue_indices.len() > 50 {
                        ui.label(
                            RichText::new(format!("仅显示前 50 / 共 {} 组", rogue_indices.len()))
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    ui.add_space(4.0);
                    if rogue_indices.is_empty() && search_active {
                        ui.label(
                            RichText::new("当前筛选条件下无匹配伪 AP 预警。")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                    }
                    for &idx in rogue_indices.iter().take(50) {
                        let alert = &wifi.rogue_aps[idx];
                        let sev_color = if alert.mixed_encryption {
                            t.err
                        } else {
                            t.warn
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "[{}]",
                                    clean_ui(&alert.severity).to_ascii_uppercase()
                                ))
                                .strong()
                                .color(sev_color),
                            );
                            ui.label(RichText::new(clean_ui(&alert.ssid)).strong());
                            ui.label(
                                RichText::new(format!(
                                    "({} 个 BSSID: {})",
                                    alert.bssids.len(),
                                    clean_ui(&alert.bssids.join(", "))
                                ))
                                .size(12.0)
                                .color(t.text_secondary),
                            );
                            if alert.mixed_encryption {
                                ui.label(RichText::new("混合加密风险").size(11.5).color(t.err));
                            }
                        });
                    }
                });
                ui.add_space(8.0);
            }

            // AP table
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "接入点（AP）清单（展示 {} / 共 {}）",
                        ap_indices.len(),
                        wifi.aps.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if ap_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 AP。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                    return;
                }
                let ap_rows = &wifi.aps;
                TableBuilder::new(ui)
                    .id_salt("wifi_aps_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(220.0)
                    .column(Column::initial(135.0).resizable(true))
                    .column(Column::initial(170.0).resizable(true))
                    .column(Column::initial(60.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(65.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in [
                            "BSSID",
                            "SSID",
                            "信道",
                            "加密",
                            "RSSI",
                            "Beacon",
                            "客户端",
                            "Deauth",
                            "操作",
                        ] {
                            h.col(|ui| {
                                ui.strong(RichText::new(title).size(12.0));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, ap_indices.len(), |mut row| {
                            let ap = &ap_rows[ap_indices[row.index()]];
                            row.col(|ui| {
                                ui.monospace(clean_ui(&ap.bssid));
                            });
                            row.col(|ui| {
                                let ssid = clean_ui(&ap.ssid);
                                let display = if ap.ssid.is_empty() {
                                    "<隐藏>".to_string()
                                } else if ap.hidden {
                                    format!("{ssid} [隐藏反推]")
                                } else {
                                    ssid
                                };
                                ui.label(RichText::new(display).color(if ap.hidden {
                                    t.warn
                                } else {
                                    t.text_primary
                                }));
                            });
                            row.col(|ui| {
                                ui.label(
                                    ap.channel
                                        .map(|c| c.to_string())
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(enc_label(&ap.encryption));
                            });
                            row.col(|ui| {
                                ui.label(
                                    ap.rssi_last
                                        .map(|r| format!("{r} dBm"))
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(ap.beacon_count.to_string());
                            });
                            row.col(|ui| {
                                ui.label(ap.client_count.to_string());
                            });
                            row.col(|ui| {
                                let total_d = ap.deauth_count + ap.disassoc_count;
                                ui.label(
                                    RichText::new(total_d.to_string()).color(if total_d > 0 {
                                        t.warn
                                    } else {
                                        t.text_muted
                                    }),
                                );
                            });
                            row.col(|ui| {
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(
                                        ap.first_packet.saturating_sub(1),
                                    ));
                                }
                            });
                        });
                    });
            });

            ui.add_space(8.0);

            // .hc22000 entries
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Hashcat 22000 哈希（PMKID / EAPOL）（展示 {} / 共 {}）",
                        hc_matches,
                        wifi.hc22000_entries.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if wifi.hc22000_entries.is_empty() {
                    ui.label(
                        RichText::new("未提取到有效 PMKID 或 EAPOL M1–M2 / M2–M3 握手。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                } else if hc_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配哈希。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                } else {
                    for &entry_idx in hc_indices {
                        let entry = &wifi.hc22000_entries[entry_idx];
                        let kind_label = match entry.kind {
                            Hc22000Kind::Pmkid => "PMKID (01)",
                            Hc22000Kind::EapolHandshake => "EAPOL (02)",
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(kind_label).strong().color(t.ok));
                            ui.label(format!(
                                "SSID={}  AP={}  STA={}",
                                clean_ui(&entry.ssid),
                                clean_ui(&entry.bssid),
                                clean_ui(&entry.sta_mac)
                            ));
                            if let Some(mp) = entry.message_pair {
                                ui.label(
                                    RichText::new(format!("msgpair=0x{mp:02x}"))
                                        .size(11.5)
                                        .color(t.text_muted),
                                );
                            }
                            if let Some(&first_pkt) = entry.packet_numbers.first()
                                && ui.small_button(format!("包 #{first_pkt}")).clicked()
                            {
                                action =
                                    Some(WirelessAction::JumpPacket(first_pkt.saturating_sub(1)));
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(clean_ui(&entry.line))
                                    .monospace()
                                    .size(11.5),
                            )
                            .selectable(true)
                            .truncate(),
                        );
                        ui.add_space(4.0);
                    }
                    if hc_matches > WIFI_TABLE_HC22000_CAP {
                        ui.label(
                            RichText::new(format!(
                                "（界面仅预览前 {} 条，共 {} 条匹配；点击「导出 .hc22000」获取全部 {} 条）",
                                WIFI_TABLE_HC22000_CAP,
                                hc_matches,
                                wifi.hc22000_entries.len()
                            ))
                            .size(11.5)
                            .color(t.text_muted),
                        );
                    }
                }
            });

            ui.add_space(8.0);

            // Clients
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "客户端（STA）清单（展示 {} / 共 {}）",
                        client_indices.len(),
                        wifi.clients.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if client_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配客户端。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                    return;
                }
                if client_matches > WIFI_TABLE_CLIENT_CAP {
                    ui.label(
                        RichText::new(format!(
                            "（仅显示前 {} / 共 {} 条）",
                            WIFI_TABLE_CLIENT_CAP, client_matches
                        ))
                        .size(11.5)
                        .color(t.text_muted),
                    );
                }
                let client_rows = &wifi.clients;
                TableBuilder::new(ui)
                    .id_salt("wifi_clients_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(180.0)
                    .column(Column::initial(135.0))
                    .column(Column::initial(200.0).resizable(true))
                    .column(Column::initial(180.0).resizable(true))
                    .column(Column::initial(70.0))
                    .column(Column::initial(65.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in [
                            "STA MAC",
                            "关联 BSSID",
                            "探测 SSID",
                            "包数",
                            "Deauth",
                            "操作",
                        ] {
                            h.col(|ui| {
                                ui.strong(RichText::new(title).size(12.0));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, client_indices.len(), |mut row| {
                            let c = &client_rows[client_indices[row.index()]];
                            row.col(|ui| {
                                ui.monospace(clean_ui(&c.mac));
                            });
                            row.col(|ui| {
                                ui.label(clean_ui(&c.associated_bssids.join(", ")));
                            });
                            row.col(|ui| {
                                ui.label(clean_ui(&c.probed_ssids.join(", ")));
                            });
                            row.col(|ui| {
                                ui.label(c.packet_count.to_string());
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(c.deauth_count.to_string()).color(
                                    if c.deauth_count > 0 {
                                        t.warn
                                    } else {
                                        t.text_muted
                                    },
                                ));
                            });
                            row.col(|ui| {
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(
                                        c.first_packet.saturating_sub(1),
                                    ));
                                }
                            });
                        });
                    });
            });

            // Deauth table
            if !wifi.deauth_events.is_empty() {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    let deauth_label = if deauth_matches > WIFI_TABLE_DEAUTH_CAP {
                        format!(
                            "Deauth / Disassoc 统计（仅显示前 {} / 共 {} 组匹配）",
                            WIFI_TABLE_DEAUTH_CAP, deauth_matches
                        )
                    } else {
                        format!("Deauth / Disassoc 统计（{} 组匹配）", deauth_matches)
                    };
                    ui.label(
                        RichText::new(deauth_label)
                            .size(13.5)
                            .strong()
                            .color(t.warn),
                    );
                    ui.add_space(4.0);
                    if deauth_indices.is_empty() && search_active {
                        ui.label(
                            RichText::new("当前筛选条件下无匹配 Deauth / Disassoc 记录。")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                        return;
                    }
                    TableBuilder::new(ui)
                        .id_salt("wifi_deauth_table")
                        .striped(true)
                        .max_scroll_height(180.0)
                        .column(Column::initial(70.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(65.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "类型",
                                "BSSID",
                                "源 MAC",
                                "目标 MAC",
                                "原因码",
                                "次数",
                                "操作",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, deauth_indices.len(), |mut row| {
                                let ev = &wifi.deauth_events[deauth_indices[row.index()]];
                                row.col(|ui| {
                                    ui.label(if ev.is_disassoc { "Disassoc" } else { "Deauth" });
                                });
                                row.col(|ui| {
                                    ui.monospace(clean_ui(&ev.bssid));
                                });
                                row.col(|ui| {
                                    ui.monospace(clean_ui(&ev.src_mac));
                                });
                                row.col(|ui| {
                                    ui.monospace(RichText::new(clean_ui(&ev.dst_mac)).color(
                                        if ev.is_broadcast {
                                            t.err
                                        } else {
                                            t.text_primary
                                        },
                                    ));
                                });
                                row.col(|ui| {
                                    ui.label(ev.reason_code.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(ev.count.to_string());
                                });
                                row.col(|ui| {
                                    if ui.small_button("跳首包").clicked() {
                                        action = Some(WirelessAction::JumpPacket(
                                            ev.first_packet.saturating_sub(1),
                                        ));
                                    }
                                });
                            });
                        });
                });
            }

            ui.add_space(6.0);
            if ui.button("在包列表中过滤无线帧 (wlan)").clicked() {
                action = Some(WirelessAction::ApplyFilter("wlan".to_string()));
            }
        });

    action
}

fn show_bt_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    bt: &BtReport,
    tshark_ok: bool,
    scanning: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;

    ScrollArea::vertical().id_salt("wireless_bt_scroll").show(ui, |ui| {
        if bt.total_bt_packets == 0 {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("当前抓包未检测到蓝牙 HCI / btsnoop 帧（link_type 187 / 201 / 251 / 254）。")
                        .color(t.text_muted),
                );
            });
            return;
        }

        card_frame(t).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!(
                    "HCI Cmd {} · Event {} · ACL {} · SCO {} · L2CAP {} · ATT {} · RFCOMM {} · OBEX {} · HID {}",
                    bt.hci_cmd_packets,
                    bt.hci_event_packets,
                    bt.hci_acl_packets,
                    bt.hci_sco_packets,
                    bt.l2cap_packets,
                    bt.att_packets,
                    bt.rfcomm_packets,
                    bt.obex_packets,
                    bt.hid_packets
                ))
                .size(11.5)
                .color(t.text_muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            tshark_ok && !scanning && !state.enriching_bt,
                            egui::Button::new(if state.enriching_bt {
                                "统计中..."
                            } else {
                                "tshark 交叉计数"
                            }),
                        )
                        .clicked()
                    {
                        action = Some(WirelessAction::EnrichBluetoothTshark);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut state.bt_search)
                            .hint_text("过滤设备 / Handle / 文件名")
                            .desired_width(180.0),
                    );
                });
            });
            if bt.tshark_enriched {
                ui.label(
                    RichText::new("✓ 已完成本机 tshark 蓝牙交叉计数（见下方说明）。")
                        .size(11.5)
                        .color(t.ok),
                );
            }
            let mut bt_truncs: Vec<&str> = Vec::new();
            if bt.devices_truncated {
                bt_truncs.push("设备");
            }
            if bt.adv_truncated {
                bt_truncs.push("广播");
            }
            if bt.att_truncated {
                bt_truncs.push("ATT句柄");
            }
            if bt.rfcomm_truncated {
                bt_truncs.push("RFCOMM");
            }
            if bt.obex_truncated {
                bt_truncs.push("OBEX");
            }
            if bt.hid_truncated {
                bt_truncs.push("HID");
            }
            if !bt_truncs.is_empty() {
                ui.label(
                    RichText::new(format!("⚠ 蓝牙结果已达上限截断：{}", bt_truncs.join("、")))
                        .size(11.5)
                        .color(t.warn),
                );
            }
            if bt.cancelled {
                ui.label(
                    RichText::new("⚠ 蓝牙分析已取消，当前结果可能不完整。")
                        .size(11.5)
                        .color(t.warn),
                );
            }
            if bt.read_errors > 0 {
                ui.label(
                    RichText::new(format!("⚠ 蓝牙读包失败 {} 次。", bt.read_errors))
                        .size(11.5)
                        .color(t.err),
                );
            }
            for note in &bt.notes {
                ui.label(
                    RichText::new(format!("• {}", futilewire_core::sanitize_terminal_inline(note)))
                        .size(11.5)
                        .color(t.text_secondary),
                );
            }
        });

        ui.add_space(8.0);
        state.bt_cache.ensure(&state.bt_search, bt);
        let search_active = !state.bt_search.trim().is_empty();
        let obex_indices = &state.bt_cache.obex_files;
        let att_indices = &state.bt_cache.att_handles;
        let att_matches = state.bt_cache.att_matches;
        let rfcomm_indices = &state.bt_cache.rfcomm_channels;
        let device_indices = &state.bt_cache.devices;
        let device_matches = state.bt_cache.device_matches;
        let hid_indices = &state.bt_cache.hid_reports;
        let hid_matches = state.bt_cache.hid_matches;

        // OBEX extracted files
        let mut selected_obex = state.selected_obex_idx;
        if !bt.obex_files.is_empty() {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "OBEX 提取文件（展示 {} / 共 {}）",
                        obex_indices.len(),
                        bt.obex_files.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.ok),
                );
                ui.add_space(4.0);
                if obex_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 OBEX 文件。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                }
                for &idx in obex_indices {
                    let f = &bt.obex_files[idx];
                    let selected = selected_obex == Some(idx);
                    Frame::new()
                        .fill(if selected { t.bg_selected } else { t.bg_elevated })
                        .stroke(Stroke::new(1.0, t.border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .selectable_label(
                                        selected,
                                        RichText::new(clean_ui(&f.artifact.filename)).strong(),
                                    )
                                    .clicked()
                                {
                                    selected_obex = Some(idx);
                                }
                                ui.label(fmt_bytes(f.artifact.size));
                                ui.label(
                                    RichText::new(clean_ui(&f.artifact.detected_mime))
                                        .size(11.5)
                                        .color(t.text_muted),
                                );
                                ui.label(
                                    RichText::new(format!("源={}", clean_ui(&f.source_proto)))
                                        .size(11.5)
                                        .color(t.text_muted),
                                );
                                ui.monospace(
                                    RichText::new(clean_ui(short_sha256_prefix(
                                        &f.artifact.sha256,
                                    )))
                                    .size(11.5),
                                );
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(
                                        f.packet_number.saturating_sub(1),
                                    ));
                                }
                                if ui.small_button("隔离落盘").clicked() {
                                    action = Some(WirelessAction::QuarantineObex(idx));
                                }
                                if ui.small_button("导出").clicked() {
                                    action = Some(WirelessAction::ExportObex(idx));
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
            ui.add_space(8.0);
        }
        state.selected_obex_idx = selected_obex;

        // BLE ATT/GATT Handles
        let mut selected_att = state.selected_att_idx;
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "BLE ATT / GATT Handle 分组汇总（展示 {} / 共 {}）",
                    att_matches,
                    bt.att_handles.len()
                ))
                .size(13.5)
                .strong(),
            );
            ui.add_space(4.0);
            if bt.att_handles.is_empty() {
                ui.label(RichText::new("未解析到 ATT 读写或通知记录。").size(12.0).color(t.text_muted));
            } else if att_indices.is_empty() && search_active {
                ui.label(
                    RichText::new("当前筛选条件下无匹配 ATT Handle。")
                        .size(12.0)
                        .color(t.text_muted),
                );
            } else {
                if att_matches > BT_TABLE_ATT_CAP {
                    ui.label(
                        RichText::new(format!(
                            "（仅显示前 {} / 共 {} 条）",
                            BT_TABLE_ATT_CAP, att_matches
                        ))
                        .size(11.5)
                        .color(t.text_muted),
                    );
                }
                TableBuilder::new(ui)
                    .id_salt("bt_att_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(220.0)
                    .column(Column::initial(72.0))
                    .column(Column::initial(130.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(60.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(75.0))
                    .column(Column::initial(180.0).resizable(true))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in ["Handle", "对端地址", "读/写", "通知/指示", "字节数", "首包", "预览", "操作"] {
                            h.col(|ui| { ui.strong(RichText::new(title).size(12.0)); });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, att_indices.len(), |mut row| {
                            let orig_idx = att_indices[row.index()];
                            let h = &bt.att_handles[orig_idx];
                            row.col(|ui| {
                                if ui.selectable_label(selected_att == Some(orig_idx), format!("0x{:04x}", h.att_handle)).clicked() {
                                    selected_att = Some(orig_idx);
                                }
                            });
                            row.col(|ui| { ui.monospace(clean_ui(h.peer_addr.as_deref().unwrap_or("-"))); });
                            row.col(|ui| { ui.label(format!("{}/{}", h.read_count, h.write_count)); });
                            row.col(|ui| { ui.label(format!("{}/{}", h.notify_count, h.indicate_count)); });
                            row.col(|ui| { ui.label(h.total_bytes.to_string()); });
                            row.col(|ui| { ui.label(format!("#{}", h.first_packet)); });
                            let preview = if h.ascii_preview.is_empty() {
                                clean_ui(&h.sample_hex)
                            } else {
                                clean_ui(&h.ascii_preview)
                            };
                            row.col(|ui| { ui.monospace(preview); });
                            row.col(|ui| {
                                ui.horizontal(|ui| {
                                    if ui.small_button("跳包").clicked() {
                                        action = Some(WirelessAction::JumpPacket(h.first_packet.saturating_sub(1)));
                                    }
                                    if ui.small_button("解码").clicked() {
                                        let payload = if h.ascii_preview.is_empty() { h.sample_hex.clone() } else { h.ascii_preview.clone() };
                                        action = Some(WirelessAction::SendToDecode(payload));
                                    }
                                });
                            });
                        });
                    });
                if let Some(sel) = selected_att
                    .filter(|i| att_indices.binary_search(i).is_ok())
                    .and_then(|i| bt.att_handles.get(i))
                {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("选中 Handle 0x{:04x}（conn=0x{:04x}）Hex / ASCII 预览{}", sel.att_handle, sel.conn_handle, if sel.concat_truncated { " [已截断]" } else { "" })).size(12.0).strong());
                    ui.add(egui::Label::new(RichText::new(clean_ui(&sel.sample_hex)).monospace().size(11.5)).selectable(true).truncate());
                    ui.add(egui::Label::new(RichText::new(clean_ui(&sel.ascii_preview)).monospace().size(11.5)).selectable(true));
                }
            }
        });
        state.selected_att_idx = selected_att;

        ui.add_space(8.0);

        // RFCOMM channels
        let mut selected_rfcomm = state.selected_rfcomm_idx;
        if !bt.rfcomm_channels.is_empty() {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "RFCOMM / SPP 串口流（展示 {} / 共 {}）",
                        rfcomm_indices.len(),
                        bt.rfcomm_channels.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if rfcomm_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 RFCOMM 串口流。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                }
                for &idx in rfcomm_indices {
                    let ch = &bt.rfcomm_channels[idx];
                    let selected = selected_rfcomm == Some(idx);
                    ui.horizontal_wrapped(|ui| {
                        if ui.selectable_label(selected, format!("conn=0x{:04x} DLCI={}", ch.conn_handle, ch.dlci)).clicked() {
                            selected_rfcomm = Some(idx);
                        }
                        ui.label(format!("TX {}B / RX {}B · {} 帧", ch.direction_tx_bytes, ch.direction_rx_bytes, ch.frame_count));
                        if ui.small_button("跳首包").clicked() {
                            action = Some(WirelessAction::JumpPacket(ch.first_packet.saturating_sub(1)));
                        }
                        if ui.small_button("送入解码台").clicked() {
                            let p = if ch.ascii_preview.is_empty() { ch.sample_hex.clone() } else { ch.ascii_preview.clone() };
                            action = Some(WirelessAction::SendToDecode(p));
                        }
                    });
                    if selected {
                        ui.add(egui::Label::new(RichText::new(clean_ui(&ch.ascii_preview)).monospace().size(11.5)).selectable(true));
                    }
                }
            });
            ui.add_space(8.0);
        }
        state.selected_rfcomm_idx = selected_rfcomm;

        // Devices & Advertising summary
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "发现的蓝牙设备（展示 {} / 共 {}）· 广播记录 {} 条",
                    device_matches,
                    bt.devices.len(),
                    bt.adv_reports.len()
                ))
                .size(13.5)
                .strong(),
            );
            ui.add_space(4.0);
            if device_indices.is_empty() && search_active {
                ui.label(
                    RichText::new("当前筛选条件下无匹配蓝牙设备。")
                        .size(12.0)
                        .color(t.text_muted),
                );
                return;
            }
            if device_matches > BT_TABLE_DEVICE_CAP {
                ui.label(
                    RichText::new(format!(
                        "（仅显示前 {} / 共 {} 条）",
                        BT_TABLE_DEVICE_CAP, device_matches
                    ))
                    .size(11.5)
                    .color(t.text_muted),
                );
            }
            TableBuilder::new(ui)
                .id_salt("bt_devices_table")
                .striped(true)
                .resizable(true)
                .max_scroll_height(200.0)
                .column(Column::initial(135.0))
                .column(Column::initial(160.0).resizable(true))
                .column(Column::initial(60.0))
                .column(Column::initial(70.0))
                .column(Column::initial(60.0))
                .column(Column::initial(180.0).resizable(true))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    for title in ["地址", "设备名", "类型", "RSSI", "广播", "UUID / 厂商", "操作"] {
                        h.col(|ui| { ui.strong(RichText::new(title).size(12.0)); });
                    }
                })
                .body(|body| {
                    body.rows(22.0, device_indices.len(), |mut row| {
                        let d = &bt.devices[device_indices[row.index()]];
                        row.col(|ui| { ui.monospace(clean_ui(&d.address)); });
                        row.col(|ui| {
                            let safe_name = d
                                .name
                                .as_deref()
                                .map(clean_ui)
                                .unwrap_or_else(|| "-".to_string());
                            ui.label(safe_name);
                        });
                        row.col(|ui| { ui.label(if d.is_ble { "BLE" } else { "Classic" }); });
                        row.col(|ui| { ui.label(d.rssi_last.map(|r| format!("{r} dBm")).unwrap_or_else(|| "-".to_string())); });
                        row.col(|ui| { ui.label(d.adv_count.to_string()); });
                        row.col(|ui| {
                            let mut parts = Vec::new();
                            if !d.service_uuids.is_empty() {
                                parts.push(clean_ui(&d.service_uuids.join(",")));
                            }
                            if !d.manufacturer_ids.is_empty() {
                                parts.push(format!("mfr:{}", clean_ui(&d.manufacturer_ids.join(","))));
                            }
                            ui.label(parts.join(" "));
                        });
                        row.col(|ui| {
                            if ui.small_button("跳首包").clicked() {
                                action = Some(WirelessAction::JumpPacket(d.first_packet.saturating_sub(1)));
                            }
                        });
                    });
                });
        });

        // HID reports
        if !bt.hid_reports.is_empty() {
            ui.add_space(8.0);
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "蓝牙 HID 报告（展示 {} / 共 {}）",
                        hid_matches,
                        bt.hid_reports.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                if hid_matches > BT_TABLE_HID_CAP {
                    ui.label(
                        RichText::new(format!(
                            "（仅显示前 {} / 共 {} 条）",
                            BT_TABLE_HID_CAP, hid_matches
                        ))
                        .size(11.5)
                        .color(t.text_muted),
                    );
                }
                ui.add_space(4.0);
                if hid_indices.is_empty() && search_active {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 HID 报告。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                }
                for &idx in hid_indices {
                    let r = &bt.hid_reports[idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "#{} [{}] conn=0x{:04x} ({}B):",
                            r.packet_number,
                            clean_ui(&r.source),
                            r.conn_handle,
                            r.len
                        ));
                        ui.monospace(clean_ui(&r.data_hex));
                        if ui.small_button("跳包").clicked() {
                            action = Some(WirelessAction::JumpPacket(r.packet_number.saturating_sub(1)));
                        }
                    });
                }
            });
        }

        ui.add_space(6.0);
        ui.allocate_ui(vec2(ui.available_width(), 28.0), |ui| {
            if ui.button("在包列表中过滤蓝牙帧 (bthci)").clicked() {
                action = Some(WirelessAction::ApplyFilter("bthci".to_string()));
            }
        });
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use futilewire_core::{WifiAp, WifiClient};

    #[test]
    fn wpa_pwd_parser_supports_escaped_semicolons_and_colons() {
        assert_eq!(
            parse_wpa_pwd_entries(" secret:ssid ; pass2 ; p\\;3:ss\\;id ; bad\\ "),
            vec!["secret:ssid", "pass2", "p;3:ss;id", "bad\\"]
        );
        assert!(parse_wpa_pwd_entries(" ; ; ").is_empty());
        assert_eq!(
            parse_wpa_pwd_entries("pass:with:colons:ssid"),
            vec!["pass:with:colons:ssid"]
        );
    }

    #[test]
    fn wifi_filter_cache_matches_ap_and_client_without_per_frame_lowercasing() {
        let mut report = WifiReport {
            total_wifi_packets: 1,
            ..Default::default()
        };
        report.aps.push(WifiAp {
            bssid: "AA:BB:CC:DD:EE:FF".to_string(),
            ssid: "CorpNet".to_string(),
            hidden: false,
            hidden_resolved_from: None,
            channel: Some(6),
            freq_mhz: None,
            encryption: WifiEncryption::Wpa2,
            beacon_count: 1,
            probe_resp_count: 0,
            deauth_count: 0,
            disassoc_count: 0,
            client_count: 1,
            rssi_min: None,
            rssi_max: None,
            rssi_last: None,
            first_packet: 1,
            last_packet: 1,
        });
        report.clients.push(WifiClient {
            mac: "11:22:33:44:55:66".to_string(),
            associated_bssids: vec!["aa:bb:cc:dd:ee:ff".to_string()],
            probed_ssids: vec!["CorpNet".to_string()],
            packet_count: 1,
            data_packets: 1,
            deauth_count: 0,
            rssi_last: None,
            first_packet: 1,
            last_packet: 1,
        });
        let mut cache = WifiFilterCache::default();
        cache.ensure("corp", &report);
        assert_eq!(cache.aps, vec![0]);
        assert_eq!(cache.clients, vec![0]);
        cache.ensure("11:22", &report);
        assert!(cache.aps.is_empty());
        assert_eq!(cache.clients, vec![0]);
        cache.ensure("aa:bb", &report);
        assert_eq!(cache.aps, vec![0]);
        assert_eq!(cache.clients, vec![0]);
        cache.clear();
        assert!(!cache.valid);
    }

    #[test]
    #[allow(clippy::permissions_set_readonly_false)]
    fn hc22000_safe_export_rejects_capture_tree_and_commits_readonly() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "fw_wireless_hc_safe_{}_{}",
            std::process::id(),
            nanos
        ));
        let cap_dir = base.join("cap");
        std::fs::create_dir_all(&cap_dir).unwrap();
        let capture = cap_dir.join("capture.pcap");
        std::fs::write(&capture, b"pcap").unwrap();
        let inside = cap_dir.join("out.hc22000");
        assert!(export_hc22000_safe(&capture, &inside, "line").is_err());
        let out_dir = base.join("out");
        let out = out_dir.join("out.hc22000");
        export_hc22000_safe(&capture, &out, "line").unwrap();
        assert!(
            std::fs::symlink_metadata(&out)
                .unwrap()
                .permissions()
                .readonly()
        );
        assert!(export_hc22000_safe(&capture, &out, "line2").is_err());
        let mut perms = std::fs::symlink_metadata(&out).unwrap().permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&out, perms);
        let _ = std::fs::remove_dir_all(&base);
    }
}
