//! Pure-Rust IEEE 802.11 wireless analysis (Radiotap, management frames,
//! EAPOL-Key / PMKID extraction) and `.hc22000` export.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::CaptureIndex;

pub const MAX_WIFI_APS: usize = 1024;
pub const MAX_WIFI_CLIENTS: usize = 2048;
pub const MAX_WIFI_DEAUTH_ENTRIES: usize = 1024;
pub const MAX_WIFI_HANDSHAKES: usize = 1024;
pub const MAX_HC22000_LINES: usize = 1024;
pub const MAX_WIFI_PMKIDS: usize = MAX_HC22000_LINES * 4;
pub const MAX_HANDSHAKE_SLOTS_PER_PAIR: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WifiEncryption {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    Wpa2Wpa3,
    Unknown,
}

impl WifiEncryption {
    fn label(&self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Wep => "WEP",
            Self::Wpa => "WPA",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Wpa2Wpa3 => "WPA2/WPA3",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WifiAp {
    pub bssid: String,
    pub ssid: String,
    pub hidden: bool,
    pub hidden_resolved_from: Option<String>,
    pub channel: Option<u8>,
    pub freq_mhz: Option<u16>,
    pub encryption: WifiEncryption,
    pub beacon_count: u64,
    pub probe_resp_count: u64,
    pub deauth_count: u64,
    pub disassoc_count: u64,
    pub client_count: u32,
    pub rssi_min: Option<i8>,
    pub rssi_max: Option<i8>,
    pub rssi_last: Option<i8>,
    pub first_packet: u32,
    pub last_packet: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WifiClient {
    pub mac: String,
    pub associated_bssids: Vec<String>,
    pub probed_ssids: Vec<String>,
    pub packet_count: u64,
    pub data_packets: u64,
    pub deauth_count: u64,
    pub rssi_last: Option<i8>,
    pub first_packet: u32,
    pub last_packet: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RogueApAlert {
    pub ssid: String,
    pub bssids: Vec<String>,
    pub mixed_encryption: bool,
    pub severity: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeauthEvent {
    pub bssid: String,
    pub src_mac: String,
    pub dst_mac: String,
    pub is_broadcast: bool,
    pub is_disassoc: bool,
    pub reason_code: u16,
    pub count: u64,
    pub first_packet: u32,
    pub last_packet: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hc22000Kind {
    Pmkid,
    EapolHandshake,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hc22000Entry {
    pub kind: Hc22000Kind,
    pub bssid: String,
    pub sta_mac: String,
    pub ssid: String,
    pub line: String,
    pub message_pair: Option<u8>,
    pub packet_numbers: Vec<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WifiReport {
    pub total_wifi_packets: u64,
    pub mgmt_packets: u64,
    pub ctrl_packets: u64,
    pub data_packets: u64,
    pub eapol_packets: u64,
    pub protected_data_packets: u64,
    pub fcs_stripped_packets: u64,
    pub aps: Vec<WifiAp>,
    pub clients: Vec<WifiClient>,
    pub rogue_aps: Vec<RogueApAlert>,
    pub deauth_events: Vec<DeauthEvent>,
    pub total_deauth_frames: u64,
    pub hc22000_entries: Vec<Hc22000Entry>,
    pub aps_truncated: bool,
    pub clients_truncated: bool,
    pub deauth_truncated: bool,
    pub hc22000_truncated: bool,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub read_errors: u64,
    #[serde(default)]
    pub io_error: Option<String>,
}

/// Radiotap header metadata used by both the protocol parser and the WiFi kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiotapMeta {
    pub header_len: usize,
    pub rssi_dbm: Option<i8>,
    pub freq_mhz: Option<u16>,
    pub channel: Option<u8>,
    pub has_fcs: bool,
}

fn channel_from_freq_mhz(freq: u16) -> Option<u8> {
    match freq {
        2412..=2472 if (freq - 2407).is_multiple_of(5) => Some(((freq - 2407) / 5) as u8),
        2484 => Some(14),
        5180..=5885 if (freq - 5000).is_multiple_of(5) && freq > 5000 => {
            Some(((freq - 5000) / 5) as u8)
        }
        5955..=7115 if (freq - 5950).is_multiple_of(5) => Some(((freq - 5950) / 5) as u8),
        _ => None,
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Compact 6-byte MAC address used as an internal state-table key. String
/// formatting is deferred until a new report row is actually created.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MacAddr([u8; 6]);

impl MacAddr {
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        let b: [u8; 6] = bytes.get(..6)?.try_into().ok()?;
        Some(Self(b))
    }

    fn is_zero(self) -> bool {
        self.0 == [0u8; 6]
    }

    fn is_group(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    fn format(self) -> String {
        let mut out = String::with_capacity(17);
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(':');
            }
            out.push(HEX_LOWER[(b >> 4) as usize] as char);
            out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_no_colon(self) -> String {
        let mut out = String::with_capacity(12);
        for b in self.0 {
            out.push(HEX_LOWER[(b >> 4) as usize] as char);
            out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn parse(text: &str) -> Option<Self> {
        let mut addr = [0u8; 6];
        let mut count = 0usize;
        for part in text.split(':') {
            if count >= 6 || part.len() != 2 {
                return None;
            }
            let hi = hex_nibble(part.as_bytes()[0])?;
            let lo = hex_nibble(part.as_bytes()[1])?;
            addr[count] = (hi << 4) | lo;
            count += 1;
        }
        (count == 6).then_some(Self(addr))
    }
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse an IEEE 802.11 Radiotap header prefix.
pub fn parse_radiotap_meta(bytes: &[u8]) -> Option<RadiotapMeta> {
    if bytes.len() < 8 || bytes[0] != 0 {
        return None;
    }
    let it_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if it_len < 8 || it_len > bytes.len() {
        return None;
    }
    let mut off = 4usize;
    if off + 4 > it_len {
        return None;
    }
    let present0 = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    off += 4;
    let mut words = 1usize;
    let mut ext = present0 & 0x8000_0000 != 0;
    while ext {
        if words >= 16 || off + 4 > it_len {
            return None;
        }
        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        off += 4;
        words += 1;
        ext = w & 0x8000_0000 != 0;
    }
    let mut meta = RadiotapMeta {
        header_len: it_len,
        ..Default::default()
    };
    let mut field_off = off;
    for bit in 0..=5u32 {
        if present0 & (1u32 << bit) == 0 {
            continue;
        }
        let (align, size) = match bit {
            0 => (8usize, 8usize),
            1 => (1, 1),
            2 => (1, 1),
            3 => (2, 4),
            4 => (2, 2),
            5 => (1, 1),
            _ => break,
        };
        field_off = (field_off + align - 1) & !(align - 1);
        if field_off + size > it_len || field_off + size > bytes.len() {
            break;
        }
        match bit {
            1 => {
                if bytes[field_off] & 0x10 != 0 {
                    meta.has_fcs = true;
                }
            }
            3 => {
                let freq = u16::from_le_bytes([bytes[field_off], bytes[field_off + 1]]);
                meta.freq_mhz = Some(freq);
                meta.channel = channel_from_freq_mhz(freq);
            }
            5 => {
                meta.rssi_dbm = Some(bytes[field_off] as i8);
            }
            _ => {}
        }
        field_off += size;
    }
    Some(meta)
}

#[derive(Default)]
struct ApState {
    has_beacon_ssid: bool,
    hidden: bool,
    resolved_from: Option<String>,
    ssid_bytes: Option<Vec<u8>>,
}

struct PendingPmkid {
    bssid: MacAddr,
    sta: MacAddr,
    pmkid_hex: String,
    packet: u32,
}

struct HsFrame {
    replay: u64,
    nonce_hex: String,
    nonce_nonzero: bool,
    mic_hex: String,
    mic_nonzero: bool,
    eapol_zeroed_hex: String,
    packet: u32,
    est_bytes: usize,
}

#[derive(Default)]
struct HandshakeState {
    m1: VecDeque<HsFrame>,
    m2: VecDeque<HsFrame>,
    m3: VecDeque<HsFrame>,
}

fn push_bounded_frame(queue: &mut VecDeque<HsFrame>, frame: HsFrame) -> usize {
    let mut freed = 0usize;
    queue.push_back(frame);
    while queue.len() > MAX_HANDSHAKE_SLOTS_PER_PAIR {
        if let Some(old) = queue.pop_front() {
            freed = freed.saturating_add(old.est_bytes);
        }
    }
    freed
}

fn handshake_state_est_bytes(state: &HandshakeState) -> usize {
    state
        .m1
        .iter()
        .chain(state.m2.iter())
        .chain(state.m3.iter())
        .map(|f| f.est_bytes)
        .fold(0usize, |acc, b| acc.saturating_add(b))
}

fn handshake_state_last_packet(state: &HandshakeState) -> u32 {
    state
        .m1
        .iter()
        .chain(state.m2.iter())
        .chain(state.m3.iter())
        .map(|f| f.packet)
        .max()
        .unwrap_or(0)
}

#[derive(Default)]
struct IeInfo {
    ssid: Option<String>,
    ssid_bytes: Option<Vec<u8>>,
    ssid_present: bool,
    ssid_hidden: bool,
    channel: Option<u8>,
    rsn: Option<RsnInfo>,
    rsn_present: bool,
    wpa_vendor: bool,
}

struct RsnInfo {
    encryption: WifiEncryption,
    pmkids: Vec<[u8; 16]>,
}

fn parse_rsn(value: &[u8]) -> Option<RsnInfo> {
    if value.len() < 2 {
        return None;
    }
    let version = u16::from_le_bytes([value[0], value[1]]);
    if version != 1 {
        return None;
    }
    let mut pos = 2usize;
    if pos + 4 > value.len() {
        return None;
    }
    pos += 4; // group cipher suite
    if pos + 2 > value.len() {
        return None;
    }
    let pairwise_count = u16::from_le_bytes([value[pos], value[pos + 1]]) as usize;
    pos += 2;
    if pairwise_count > 64 {
        return None;
    }
    let skip = pairwise_count.checked_mul(4)?;
    if pos.checked_add(skip)? > value.len() {
        return None;
    }
    pos += skip;
    if pos + 2 > value.len() {
        return None;
    }
    let akm_count = u16::from_le_bytes([value[pos], value[pos + 1]]) as usize;
    pos += 2;
    let akm_start = pos;
    let total_akm_bytes = akm_count.checked_mul(4)?;
    if akm_start.checked_add(total_akm_bytes)? > value.len() {
        return None;
    }
    let mut has_psk = false;
    let mut has_wpa3 = false;
    for i in 0..akm_count.min(64) {
        let suite = &value[akm_start + i * 4..akm_start + (i + 1) * 4];
        if suite[0..3] == [0x00, 0x0f, 0xac] {
            match suite[3] {
                2 | 4 | 6 | 20 | 21 => has_psk = true,
                5 | 8 | 9 | 12 | 18 | 24 | 25 => has_wpa3 = true,
                _ => {}
            }
        }
    }
    pos = akm_start + total_akm_bytes;
    let encryption = if has_psk && has_wpa3 {
        WifiEncryption::Wpa2Wpa3
    } else if has_wpa3 {
        WifiEncryption::Wpa3
    } else {
        WifiEncryption::Wpa2
    };

    let mut pmkids = Vec::new();
    if pos + 2 <= value.len() {
        pos += 2; // RSN capabilities
        if pos + 2 <= value.len() {
            let pmkid_count = u16::from_le_bytes([value[pos], value[pos + 1]]) as usize;
            pos += 2;
            for _ in 0..pmkid_count.min(256) {
                if pos + 16 > value.len() {
                    break;
                }
                let mut pm = [0u8; 16];
                pm.copy_from_slice(&value[pos..pos + 16]);
                pos += 16;
                if pm.iter().any(|&b| b != 0) {
                    pmkids.push(pm);
                }
            }
        }
    }
    Some(RsnInfo { encryption, pmkids })
}

fn parse_ssid(value: &[u8]) -> (Option<String>, Option<Vec<u8>>, bool, bool) {
    // Returns (display_ssid, raw_bytes, present, hidden).
    // Preserve raw octets including trailing NULs for exact `.hc22000` ESSID encoding (DS3-11 / P3-3).
    let take = value.len().min(32);
    let raw = &value[..take];
    if raw.is_empty() || raw.iter().all(|&b| b == 0) {
        return (None, None, true, true);
    }
    let mut disp_end = raw.len();
    while disp_end > 0 && raw[disp_end - 1] == 0 {
        disp_end -= 1;
    }
    let display = String::from_utf8_lossy(&raw[..disp_end]).into_owned();
    (Some(display), Some(raw.to_vec()), true, false)
}

fn parse_ies(bytes: &[u8]) -> IeInfo {
    let mut info = IeInfo::default();
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos + 2 <= bytes.len() && guard < 256 {
        guard += 1;
        let tag = bytes[pos];
        let len = bytes[pos + 1] as usize;
        let start = pos + 2;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let value = &bytes[start..end];
        match tag {
            0 => {
                let (ssid, ssid_bytes, present, hidden) = parse_ssid(value);
                info.ssid = ssid;
                info.ssid_bytes = ssid_bytes;
                info.ssid_present = present;
                info.ssid_hidden = hidden;
            }
            3 => {
                if let Some(&ch) = value.first() {
                    info.channel = Some(ch);
                }
            }
            48 => {
                info.rsn_present = true;
                info.rsn = parse_rsn(value);
            }
            221 if value.len() >= 4
                && value[0] == 0x00
                && value[1] == 0x50
                && value[2] == 0xf2
                && value[3] == 0x01 =>
            {
                info.wpa_vendor = true;
            }
            _ => {}
        }
        pos = end;
    }
    info
}

fn encryption_for(info: &IeInfo, privacy: bool) -> WifiEncryption {
    if let Some(rsn) = &info.rsn {
        rsn.encryption.clone()
    } else if info.rsn_present {
        // A present but malformed RSN IE must not silently downgrade the
        // security classification to WEP/Open.
        WifiEncryption::Unknown
    } else if info.wpa_vendor {
        WifiEncryption::Wpa
    } else if privacy {
        WifiEncryption::Wep
    } else {
        WifiEncryption::Open
    }
}

fn extract_kde_pmkids(key_data: &[u8]) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos + 2 <= key_data.len() && guard < 64 {
        guard += 1;
        let tag = key_data[pos];
        let len = key_data[pos + 1] as usize;
        let start = pos + 2;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > key_data.len() {
            break;
        }
        if tag == 0xdd && len >= 20 {
            let v = &key_data[start..end];
            if v[0..4] == [0x00, 0x0f, 0xac, 0x04] {
                let mut pm = [0u8; 16];
                pm.copy_from_slice(&v[4..20]);
                if pm.iter().any(|&b| b != 0) {
                    out.push(pm);
                }
            }
        }
        pos = end;
    }
    out
}

fn eapol_zeroed_hex(raw: &[u8]) -> String {
    let mut z = raw.to_vec();
    if z.len() >= 97 {
        for b in &mut z[81..97] {
            *b = 0;
        }
    }
    hex::encode(z)
}

struct Analyzer<'a> {
    index: &'a CaptureIndex,
    report: WifiReport,
    ap_index: HashMap<MacAddr, usize>,
    ap_state: HashMap<MacAddr, ApState>,
    client_index: HashMap<MacAddr, usize>,
    client_associated_macs: HashMap<MacAddr, HashSet<MacAddr>>,
    deauth_index: HashMap<(MacAddr, MacAddr, MacAddr, bool, u16), usize>,
    pending_pmkids: Vec<PendingPmkid>,
    pmkid_seen: HashSet<(MacAddr, MacAddr, [u8; 16])>,
    handshakes: HashMap<(MacAddr, MacAddr, u32), HandshakeState>,
    handshake_epochs: HashMap<(MacAddr, MacAddr), u32>,
    broadcast_epochs: HashMap<MacAddr, u32>,
    active_handshake_pairs: HashMap<MacAddr, HashSet<MacAddr>>,
    handshake_bytes: usize,
    global_epoch_floor: u32,
    next_global_epoch: u32,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> Analyzer<'a> {
    fn new(index: &'a CaptureIndex, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            index,
            report: WifiReport::default(),
            ap_index: HashMap::new(),
            ap_state: HashMap::new(),
            client_index: HashMap::new(),
            client_associated_macs: HashMap::new(),
            deauth_index: HashMap::new(),
            pending_pmkids: Vec::new(),
            pmkid_seen: HashSet::new(),
            handshakes: HashMap::new(),
            handshake_epochs: HashMap::new(),
            broadcast_epochs: HashMap::new(),
            active_handshake_pairs: HashMap::new(),
            handshake_bytes: 0,
            global_epoch_floor: 0,
            next_global_epoch: 1,
            cancel,
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn ensure_ap(&mut self, bssid: MacAddr, pkt: u32) -> Option<usize> {
        if bssid.is_zero() || bssid.is_group() {
            return None;
        }
        if let Some(&idx) = self.ap_index.get(&bssid) {
            return Some(idx);
        }
        if self.report.aps.len() >= MAX_WIFI_APS {
            self.report.aps_truncated = true;
            return None;
        }
        let idx = self.report.aps.len();
        self.report.aps.push(WifiAp {
            bssid: bssid.format(),
            ssid: String::new(),
            hidden: false,
            hidden_resolved_from: None,
            channel: None,
            freq_mhz: None,
            encryption: WifiEncryption::Unknown,
            beacon_count: 0,
            probe_resp_count: 0,
            deauth_count: 0,
            disassoc_count: 0,
            client_count: 0,
            rssi_min: None,
            rssi_max: None,
            rssi_last: None,
            first_packet: pkt,
            last_packet: pkt,
        });
        self.ap_index.insert(bssid, idx);
        self.ap_state.insert(bssid, ApState::default());
        Some(idx)
    }

    fn touch_ap(&mut self, idx: usize, pkt: u32, meta: Option<&RadiotapMeta>) {
        let Some(ap) = self.report.aps.get_mut(idx) else {
            return;
        };
        ap.first_packet = ap.first_packet.min(pkt);
        ap.last_packet = ap.last_packet.max(pkt);
        if let Some(m) = meta {
            if let Some(freq) = m.freq_mhz {
                ap.freq_mhz = Some(freq);
            }
            if let Some(ch) = m.channel {
                ap.channel.get_or_insert(ch);
            }
            if let Some(rssi) = m.rssi_dbm {
                ap.rssi_min = Some(ap.rssi_min.map_or(rssi, |v| v.min(rssi)));
                ap.rssi_max = Some(ap.rssi_max.map_or(rssi, |v| v.max(rssi)));
                ap.rssi_last = Some(rssi);
            }
        }
    }

    fn ensure_client(&mut self, mac: MacAddr, pkt: u32) -> Option<usize> {
        if mac.is_zero() || mac.is_group() {
            return None;
        }
        if let Some(&idx) = self.client_index.get(&mac) {
            return Some(idx);
        }
        if self.report.clients.len() >= MAX_WIFI_CLIENTS {
            self.report.clients_truncated = true;
            return None;
        }
        let idx = self.report.clients.len();
        self.report.clients.push(WifiClient {
            mac: mac.format(),
            associated_bssids: Vec::new(),
            probed_ssids: Vec::new(),
            packet_count: 0,
            data_packets: 0,
            deauth_count: 0,
            rssi_last: None,
            first_packet: pkt,
            last_packet: pkt,
        });
        self.client_index.insert(mac, idx);
        Some(idx)
    }

    fn touch_client(&mut self, idx: usize, pkt: u32, meta: Option<&RadiotapMeta>) {
        let Some(c) = self.report.clients.get_mut(idx) else {
            return;
        };
        c.first_packet = c.first_packet.min(pkt);
        c.last_packet = c.last_packet.max(pkt);
        if let Some(m) = meta
            && let Some(rssi) = m.rssi_dbm
        {
            c.rssi_last = Some(rssi);
        }
    }

    fn push_unique(list: &mut Vec<String>, value: &str) {
        const MAX_ITEMS: usize = 64;
        if value.is_empty() || list.len() >= MAX_ITEMS {
            return;
        }
        if !list.iter().any(|v| v == value) {
            list.push(value.to_string());
        }
    }

    fn push_client_bssid(&mut self, client_idx: usize, client_mac: MacAddr, bssid: MacAddr) {
        const MAX_ITEMS: usize = 64;
        if client_mac.is_zero() || client_mac.is_group() || bssid.is_zero() || bssid.is_group() {
            return;
        }
        let Some(client) = self.report.clients.get(client_idx) else {
            return;
        };
        if client.associated_bssids.len() >= MAX_ITEMS {
            return;
        }
        if !self
            .client_associated_macs
            .entry(client_mac)
            .or_default()
            .insert(bssid)
        {
            return;
        }
        if let Some(client) = self.report.clients.get_mut(client_idx)
            && client.associated_bssids.len() < MAX_ITEMS
        {
            client.associated_bssids.push(bssid.format());
        }
    }

    fn record_pmkid_mac(&mut self, bssid: MacAddr, sta: MacAddr, pmkid: [u8; 16], pkt: u32) {
        if bssid.is_zero() || sta.is_zero() || bssid.is_group() || sta.is_group() {
            return;
        }
        let key = (bssid, sta, pmkid);
        if self.pmkid_seen.contains(&key) {
            return;
        }
        if self.pending_pmkids.len() >= MAX_WIFI_PMKIDS {
            self.report.hc22000_truncated = true;
            return;
        }
        self.pmkid_seen.insert(key);
        self.pending_pmkids.push(PendingPmkid {
            bssid,
            sta,
            pmkid_hex: hex::encode(pmkid),
            packet: pkt,
        });
    }

    #[cfg(test)]
    fn record_pmkid(&mut self, bssid: &str, sta: &str, pmkid: [u8; 16], pkt: u32) {
        if let (Some(bssid), Some(sta)) = (MacAddr::parse(bssid), MacAddr::parse(sta)) {
            self.record_pmkid_mac(bssid, sta, pmkid, pkt);
        }
    }

    fn handle_ap_frame(
        &mut self,
        pkt: u32,
        bssid: MacAddr,
        body: &[u8],
        meta: Option<&RadiotapMeta>,
        is_beacon: bool,
    ) {
        if body.len() < 12 {
            return;
        }
        let info = parse_ies(&body[12..]);
        let privacy = u16::from_le_bytes([body[10], body[11]]) & 0x0010 != 0;
        let Some(idx) = self.ensure_ap(bssid, pkt) else {
            return;
        };
        self.touch_ap(idx, pkt, meta);
        let Some(ap) = self.report.aps.get_mut(idx) else {
            return;
        };
        if is_beacon {
            ap.beacon_count = ap.beacon_count.saturating_add(1);
            let enc = encryption_for(&info, privacy);
            if enc != WifiEncryption::Unknown {
                ap.encryption = enc;
            }
        } else {
            ap.probe_resp_count = ap.probe_resp_count.saturating_add(1);
            if ap.encryption == WifiEncryption::Unknown {
                let enc = encryption_for(&info, privacy);
                if enc != WifiEncryption::Unknown {
                    ap.encryption = enc;
                }
            }
        }
        if let Some(ch) = info.channel {
            ap.channel = Some(ch);
        }
        if let Some(freq) = meta.and_then(|m| m.freq_mhz)
            && ap.freq_mhz.is_none()
        {
            ap.freq_mhz = Some(freq);
        }
        let state = self.ap_state.entry(bssid).or_default();
        if is_beacon {
            if let Some(ssid) = &info.ssid {
                ap.ssid = ssid.clone();
                ap.hidden = false;
                ap.hidden_resolved_from = None;
                state.has_beacon_ssid = true;
                state.hidden = false;
                state.resolved_from = None;
                state.ssid_bytes = info.ssid_bytes.clone();
            } else if (info.ssid_hidden || !info.ssid_present) && !state.has_beacon_ssid {
                state.hidden = true;
                ap.hidden = true;
                if ap.ssid.is_empty() {
                    ap.hidden_resolved_from = None;
                } else {
                    ap.hidden_resolved_from = state.resolved_from.clone();
                }
            }
        } else if let Some(ssid) = &info.ssid
            && !state.has_beacon_ssid
        {
            if state.hidden {
                ap.ssid = ssid.clone();
                ap.hidden = true;
                ap.hidden_resolved_from = Some("probe_response".to_string());
                state.resolved_from = Some("probe_response".to_string());
                state.ssid_bytes = info.ssid_bytes.clone();
            } else if ap.ssid.is_empty() {
                ap.ssid = ssid.clone();
                state.resolved_from = Some("probe_response".to_string());
                state.ssid_bytes = info.ssid_bytes.clone();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_assoc_req(
        &mut self,
        pkt: u32,
        sta: MacAddr,
        bssid: MacAddr,
        ie_body: &[u8],
        meta: Option<&RadiotapMeta>,
        _is_reassoc: bool,
        pmkids: &mut Vec<[u8; 16]>,
    ) {
        let info = parse_ies(ie_body);
        if let Some(cidx) = self.ensure_client(sta, pkt) {
            self.touch_client(cidx, pkt, meta);
            if let Some(c) = self.report.clients.get_mut(cidx) {
                c.packet_count = c.packet_count.saturating_add(1);
            }
            self.push_client_bssid(cidx, sta, bssid);
        }
        let idx = self.ensure_ap(bssid, pkt);
        if let Some(idx) = idx {
            self.touch_ap(idx, pkt, meta);
            let state = self.ap_state.entry(bssid).or_default();
            if let Some(ap) = self.report.aps.get_mut(idx) {
                if let Some(rsn) = &info.rsn
                    && ap.encryption == WifiEncryption::Unknown
                {
                    ap.encryption = rsn.encryption.clone();
                }
                if let Some(ssid) = &info.ssid
                    && ap.ssid.is_empty()
                    && (state.hidden || !state.has_beacon_ssid)
                {
                    ap.ssid = ssid.clone();
                    state.ssid_bytes = info.ssid_bytes.clone();
                    if state.hidden {
                        state.resolved_from = Some("assoc_request".to_string());
                        ap.hidden = true;
                        ap.hidden_resolved_from = Some("assoc_request".to_string());
                    }
                }
                if let Some(ch) = info.channel {
                    ap.channel.get_or_insert(ch);
                }
            }
        }
        if let Some(rsn) = &info.rsn {
            for pm in &rsn.pmkids {
                pmkids.push(*pm);
            }
        }
    }

    fn handle_probe_req(
        &mut self,
        pkt: u32,
        sta: MacAddr,
        body: &[u8],
        meta: Option<&RadiotapMeta>,
    ) {
        let info = parse_ies(body);
        if sta.is_zero() || sta.is_group() {
            return;
        }
        if let Some(cidx) = self.ensure_client(sta, pkt) {
            self.touch_client(cidx, pkt, meta);
            if let Some(c) = self.report.clients.get_mut(cidx) {
                c.packet_count = c.packet_count.saturating_add(1);
                if let Some(ssid) = &info.ssid {
                    Self::push_unique(&mut c.probed_ssids, ssid);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_deauth(
        &mut self,
        pkt: u32,
        subtype: u8,
        bssid: MacAddr,
        src: MacAddr,
        dst: MacAddr,
        is_broadcast: bool,
        body: &[u8],
        meta: Option<&RadiotapMeta>,
    ) {
        if bssid.is_zero() || bssid.is_group() {
            return;
        }
        let reason_code = if body.len() >= 2 {
            u16::from_le_bytes([body[0], body[1]])
        } else {
            0
        };
        let is_disassoc = subtype == 10;
        self.report.total_deauth_frames = self.report.total_deauth_frames.saturating_add(1);
        let key = (bssid, src, dst, is_disassoc, reason_code);
        if let Some(&idx) = self.deauth_index.get(&key) {
            if let Some(ev) = self.report.deauth_events.get_mut(idx) {
                ev.count = ev.count.saturating_add(1);
                ev.last_packet = ev.last_packet.max(pkt);
            }
        } else if self.report.deauth_events.len() < MAX_WIFI_DEAUTH_ENTRIES {
            let idx = self.report.deauth_events.len();
            self.report.deauth_events.push(DeauthEvent {
                bssid: bssid.format(),
                src_mac: src.format(),
                dst_mac: dst.format(),
                is_broadcast,
                is_disassoc,
                reason_code,
                count: 1,
                first_packet: pkt,
                last_packet: pkt,
            });
            self.deauth_index.insert(key, idx);
        } else {
            self.report.deauth_truncated = true;
        }
        let aidx = self.ensure_ap(bssid, pkt);
        if let Some(aidx) = aidx {
            self.touch_ap(aidx, pkt, meta);
            if let Some(ap) = self.report.aps.get_mut(aidx) {
                if is_disassoc {
                    ap.disassoc_count = ap.disassoc_count.saturating_add(1);
                } else {
                    ap.deauth_count = ap.deauth_count.saturating_add(1);
                }
                ap.last_packet = ap.last_packet.max(pkt);
            }
        }
        for mac in [src, dst] {
            if mac == bssid || mac.is_zero() || (is_broadcast && mac == dst) {
                continue;
            }
            if mac.is_group() {
                continue;
            }
            if let Some(cidx) = self.ensure_client(mac, pkt) {
                self.touch_client(cidx, pkt, meta);
                if let Some(c) = self.report.clients.get_mut(cidx) {
                    c.deauth_count = c.deauth_count.saturating_add(1);
                }
            }
        }
    }

    fn bump_broadcast_epoch(&mut self, bssid: MacAddr) {
        const MAX_HANDSHAKE_EPOCHS: usize = 4096;
        if let Some(e) = self.broadcast_epochs.get_mut(&bssid) {
            *e = e.saturating_add(1);
            return;
        }
        if self.broadcast_epochs.len() >= MAX_HANDSHAKE_EPOCHS {
            let victim = self
                .broadcast_epochs
                .iter()
                .map(|(k, v)| {
                    let active = self.active_handshake_pairs.contains_key(k);
                    (if active { 1u8 } else { 0u8 }, *v, *k)
                })
                .min()
                .map(|(_, _, k)| k);
            if let Some(victim) = victim {
                self.broadcast_epochs.remove(&victim);
                self.report.hc22000_truncated = true;
            } else {
                self.global_epoch_floor = self.next_global_epoch;
                self.next_global_epoch = self.next_global_epoch.saturating_add(1);
                self.report.hc22000_truncated = true;
                return;
            }
        }
        self.broadcast_epochs.insert(bssid, 1);
    }

    fn bump_handshake_epoch(&mut self, bssid: MacAddr, sta: MacAddr) {
        const MAX_HANDSHAKE_EPOCHS: usize = 4096;
        let pair = (bssid, sta);
        if let Some(e) = self.handshake_epochs.get_mut(&pair) {
            *e = e.saturating_add(1);
            return;
        }
        if self.handshake_epochs.len() >= MAX_HANDSHAKE_EPOCHS {
            let victim = self
                .handshake_epochs
                .iter()
                .map(|(k, v)| {
                    let active = self
                        .active_handshake_pairs
                        .get(&k.0)
                        .is_some_and(|stas| stas.contains(&k.1));
                    (if active { 1u8 } else { 0u8 }, *v, *k)
                })
                .min()
                .map(|(_, _, k)| k);
            if let Some(victim) = victim {
                self.handshake_epochs.remove(&victim);
                self.report.hc22000_truncated = true;
            } else {
                self.global_epoch_floor = self.next_global_epoch;
                self.next_global_epoch = self.next_global_epoch.saturating_add(1);
                self.report.hc22000_truncated = true;
                return;
            }
        }
        self.handshake_epochs.insert(pair, 1);
    }

    fn pick_handshake_victim(&self) -> Option<(MacAddr, MacAddr, u32)> {
        self.handshakes
            .iter()
            .map(|(key, state)| {
                let (bssid, sta, epoch) = *key;
                let current_epoch = self
                    .handshake_epochs
                    .get(&(bssid, sta))
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(self.broadcast_epochs.get(&bssid).copied().unwrap_or(0))
                    .saturating_add(self.global_epoch_floor);
                let stale = current_epoch != epoch;
                let has_valid_m2 = state.m2.iter().any(|m| m.mic_nonzero);
                let rank = if stale {
                    0u8
                } else if !has_valid_m2 {
                    1u8
                } else {
                    2u8
                };
                (rank, handshake_state_last_packet(state), *key)
            })
            .min()
            .map(|(_, _, key)| key)
    }

    fn handle_data(
        &mut self,
        pkt: u32,
        frame: &[u8],
        subtype: u8,
        flags: u8,
        meta: Option<&RadiotapMeta>,
    ) -> bool {
        let to_ds = flags & 0x01 != 0;
        let from_ds = flags & 0x02 != 0;
        let protected = flags & 0x40 != 0;
        let mut header_len = 24usize;
        if to_ds && from_ds {
            header_len += 6;
        }
        if subtype & 0x08 != 0 {
            header_len += 2;
            if flags & 0x80 != 0 {
                header_len += 4;
            }
        }
        if frame.len() < 24 {
            return false;
        }
        let Some(addr1) = MacAddr::from_slice(&frame[4..10]) else {
            return false;
        };
        let Some(addr2) = MacAddr::from_slice(&frame[10..16]) else {
            return false;
        };
        let Some(addr3) = MacAddr::from_slice(&frame[16..22]) else {
            return false;
        };
        let (bssid, sta) = match (to_ds, from_ds) {
            (false, false) => (addr3, addr2),
            (true, false) => (addr1, addr2),
            (false, true) => (addr2, addr1),
            (true, true) => (addr1, addr2),
        };
        if !sta.is_zero()
            && !sta.is_group()
            && let Some(cidx) = self.ensure_client(sta, pkt)
        {
            self.touch_client(cidx, pkt, meta);
            if let Some(c) = self.report.clients.get_mut(cidx) {
                c.packet_count = c.packet_count.saturating_add(1);
                c.data_packets = c.data_packets.saturating_add(1);
            }
            self.push_client_bssid(cidx, sta, bssid);
        }
        if protected {
            self.report.protected_data_packets =
                self.report.protected_data_packets.saturating_add(1);
            return true;
        }
        if frame.len() < header_len {
            return true;
        }
        let l3 = &frame[header_len..];
        if l3.len() < 8 || l3[0..8] != [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e] {
            return true;
        }
        let eapol = &l3[8..];
        if eapol.len() < 4 {
            return true;
        }
        let version = eapol[0];
        let eapol_type = eapol[1];
        if !(1..=3).contains(&version) || eapol_type != 3 {
            return true;
        }
        let declared_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
        // K-07: reject truncated EAPOL-Key frames whose declared EAPOL or
        // Key Data length exceeds the captured bytes.
        if declared_len < 95 {
            return true;
        }
        let Some(total) = 4usize.checked_add(declared_len) else {
            return true;
        };
        if total > eapol.len() {
            return true;
        }
        let raw = &eapol[..total];
        let key = &raw[4..];
        if key.len() < 95 {
            return true;
        }
        let desc_type = key[0];
        if !matches!(desc_type, 2 | 254) {
            return true;
        }
        let ki = u16::from_be_bytes([key[1], key[2]]);
        let replay = u64::from_be_bytes([
            key[5], key[6], key[7], key[8], key[9], key[10], key[11], key[12],
        ]);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&key[13..45]);
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&key[77..93]);
        let kd_len = u16::from_be_bytes([key[93], key[94]]) as usize;
        let Some(kd_end) = 99usize.checked_add(kd_len) else {
            return true;
        };
        if kd_end > total || kd_end > eapol.len() {
            return true;
        }
        let key_data = &raw[99..kd_end];
        let ack = ki & 0x0080 != 0;
        let has_mic = ki & 0x0100 != 0;
        let install = ki & 0x0040 != 0;
        let secure = ki & 0x0200 != 0;
        let msg_num = if ack && !has_mic {
            Some(1u8)
        } else if !ack && has_mic && !secure {
            Some(2)
        } else if ack && has_mic && install {
            Some(3)
        } else if !ack && has_mic && secure && !install {
            Some(4)
        } else {
            None
        };
        let Some(msg_num) = msg_num else {
            return true;
        };
        if bssid.is_zero() || bssid.is_group() || sta.is_zero() || sta.is_group() {
            return true;
        }
        self.report.eapol_packets = self.report.eapol_packets.saturating_add(1);
        if msg_num == 1 {
            for pm in extract_kde_pmkids(key_data) {
                self.record_pmkid_mac(bssid, sta, pm, pkt);
            }
        }
        if msg_num == 4 {
            return true;
        }
        const MAX_EAPOL_FRAME_BYTES: usize = 4096;
        const MAX_WIFI_HANDSHAKE_BYTES: usize = 16 * 1024 * 1024;
        if raw.len() > MAX_EAPOL_FRAME_BYTES {
            self.report.hc22000_truncated = true;
            return true;
        }
        let est_bytes = raw.len().saturating_mul(2).saturating_add(96);
        let uni_epoch = self
            .handshake_epochs
            .get(&(bssid, sta))
            .copied()
            .unwrap_or(0);
        let bcast_epoch = self.broadcast_epochs.get(&bssid).copied().unwrap_or(0);
        let epoch = uni_epoch
            .saturating_add(bcast_epoch)
            .saturating_add(self.global_epoch_floor);
        let key_pair = (bssid, sta, epoch);
        if !self.handshakes.contains_key(&key_pair)
            && self.handshakes.len() >= MAX_WIFI_HANDSHAKES * 8
        {
            if let Some(victim) = self.pick_handshake_victim() {
                if let Some(state) = self.handshakes.remove(&victim) {
                    let freed = handshake_state_est_bytes(&state);
                    self.handshake_bytes = self.handshake_bytes.saturating_sub(freed);
                }
                let still_active = self
                    .handshakes
                    .keys()
                    .any(|&(b, s, _)| b == victim.0 && s == victim.1);
                if !still_active && let Some(set) = self.active_handshake_pairs.get_mut(&victim.0) {
                    set.remove(&victim.1);
                    if set.is_empty() {
                        self.active_handshake_pairs.remove(&victim.0);
                    }
                }
                self.report.hc22000_truncated = true;
            } else {
                self.report.hc22000_truncated = true;
                return true;
            }
        }
        // Account for bytes that will be evicted when this pair/message queue is already full,
        // so hitting the global byte budget does not permanently drop newer real handshakes.
        let evict_bytes = self
            .handshakes
            .get(&key_pair)
            .map(|state| {
                let q = match msg_num {
                    1 => &state.m1,
                    2 => &state.m2,
                    3 => &state.m3,
                    _ => return 0usize,
                };
                if q.len() >= MAX_HANDSHAKE_SLOTS_PER_PAIR {
                    q.front().map_or(0usize, |old| old.est_bytes)
                } else {
                    0usize
                }
            })
            .unwrap_or(0);
        if self
            .handshake_bytes
            .saturating_sub(evict_bytes)
            .saturating_add(est_bytes)
            > MAX_WIFI_HANDSHAKE_BYTES
        {
            self.report.hc22000_truncated = true;
            return true;
        }
        let frame_rec = HsFrame {
            replay,
            nonce_hex: hex::encode(nonce),
            nonce_nonzero: nonce.iter().any(|&b| b != 0),
            mic_hex: hex::encode(mic),
            mic_nonzero: mic.iter().any(|&b| b != 0),
            eapol_zeroed_hex: eapol_zeroed_hex(raw),
            packet: pkt,
            est_bytes,
        };
        self.handshake_bytes = self.handshake_bytes.saturating_add(est_bytes);
        let freed = if let Some(state) = self.handshakes.get_mut(&key_pair) {
            match msg_num {
                1 => push_bounded_frame(&mut state.m1, frame_rec),
                2 => push_bounded_frame(&mut state.m2, frame_rec),
                3 => push_bounded_frame(&mut state.m3, frame_rec),
                _ => 0,
            }
        } else {
            let mut state = HandshakeState::default();
            let f = match msg_num {
                1 => push_bounded_frame(&mut state.m1, frame_rec),
                2 => push_bounded_frame(&mut state.m2, frame_rec),
                3 => push_bounded_frame(&mut state.m3, frame_rec),
                _ => 0,
            };
            self.handshakes.insert(key_pair, state);
            self.active_handshake_pairs
                .entry(bssid)
                .or_default()
                .insert(sta);
            f
        };
        self.handshake_bytes = self.handshake_bytes.saturating_sub(freed);
        true
    }

    fn process_packet(&mut self, file: &mut std::fs::File, scratch: &mut Vec<u8>, idx: usize) {
        let Some(rec) = self.index.packets.get(idx) else {
            return;
        };
        if !matches!(rec.link_type, 105 | 127) {
            return;
        }
        let link_type = rec.link_type;
        if let Err(err) = self.index.read_packet_bytes_into(file, idx, scratch) {
            self.report.read_errors = self.report.read_errors.saturating_add(1);
            if self.report.io_error.is_none() {
                self.report.io_error = Some(err.to_string());
            }
            return;
        }
        let bytes: &[u8] = scratch.as_slice();
        let meta = if link_type == 127 {
            let Some(m) = parse_radiotap_meta(bytes) else {
                return;
            };
            Some(m)
        } else {
            None
        };
        let start = meta.map_or(0usize, |m| m.header_len);
        if start >= bytes.len() {
            return;
        }
        let mut frame: &[u8] = &bytes[start..];
        if meta.is_some_and(|m| m.has_fcs) {
            if frame.len() <= 4 {
                return;
            }
            frame = &frame[..frame.len() - 4];
            self.report.fcs_stripped_packets = self.report.fcs_stripped_packets.saturating_add(1);
        }
        if frame.len() < 2 {
            return;
        }
        self.report.total_wifi_packets = self.report.total_wifi_packets.saturating_add(1);
        let pkt = (idx as u32).saturating_add(1);
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let frame_type = (fc >> 2) & 0x3;
        let subtype = ((fc >> 4) & 0xf) as u8;
        let flags = (fc >> 8) as u8;
        match frame_type {
            0 => {
                self.report.mgmt_packets = self.report.mgmt_packets.saturating_add(1);
                if frame.len() < 24 {
                    return;
                }
                let Some(addr1) = MacAddr::from_slice(&frame[4..10]) else {
                    return;
                };
                let Some(addr2) = MacAddr::from_slice(&frame[10..16]) else {
                    return;
                };
                let Some(addr3) = MacAddr::from_slice(&frame[16..22]) else {
                    return;
                };
                let body = &frame[24..];
                match subtype {
                    8 | 5 => {
                        self.handle_ap_frame(pkt, addr3, body, meta.as_ref(), subtype == 8);
                    }
                    4 => self.handle_probe_req(pkt, addr2, body, meta.as_ref()),
                    0 | 2 => {
                        let fixed = if subtype == 0 { 4usize } else { 10usize };
                        if body.len() < fixed {
                            return;
                        }
                        let mut pmkids = Vec::new();
                        let bssid = if addr1.is_zero() || addr1.is_group() {
                            addr3
                        } else {
                            addr1
                        };
                        self.handle_assoc_req(
                            pkt,
                            addr2,
                            bssid,
                            &body[fixed..],
                            meta.as_ref(),
                            subtype == 2,
                            &mut pmkids,
                        );
                        for pm in pmkids {
                            self.record_pmkid_mac(bssid, addr2, pm, pkt);
                        }
                    }
                    10 | 12 => {
                        let is_broadcast = frame[4] & 0x01 != 0;
                        self.handle_deauth(
                            pkt,
                            subtype,
                            addr3,
                            addr2,
                            addr1,
                            is_broadcast,
                            body,
                            meta.as_ref(),
                        );
                        // Advance handshake epoch in O(1)/O(active_stas_for_bssid) using reverse index;
                        // when either epoch map saturates, evict the oldest/inactive entry so
                        // post-deauth handshakes never pair with stale sessions and new pairs
                        // are still accepted.
                        if is_broadcast {
                            if self.active_handshake_pairs.contains_key(&addr3) {
                                self.bump_broadcast_epoch(addr3);
                            }
                        } else {
                            let sta = if addr1 == addr3 { addr2 } else { addr1 };
                            let is_active = self
                                .active_handshake_pairs
                                .get(&addr3)
                                .is_some_and(|stas| stas.contains(&sta));
                            if is_active {
                                self.bump_handshake_epoch(addr3, sta);
                            }
                        }
                    }
                    _ => {}
                }
            }
            1 => {
                self.report.ctrl_packets = self.report.ctrl_packets.saturating_add(1);
            }
            2 => {
                self.report.data_packets = self.report.data_packets.saturating_add(1);
                self.handle_data(pkt, frame, subtype, flags, meta.as_ref());
            }
            _ => {}
        }
    }

    fn finalize(mut self) -> WifiReport {
        if self.cancelled() {
            self.report.cancelled = true;
            return self.report;
        }
        // Resolve per-AP client counts in O(clients * associated_bssids) instead of O(aps * clients).
        let mut ap_client_counts: HashMap<String, u32> = HashMap::new();
        for c in &self.report.clients {
            for b in &c.associated_bssids {
                let cnt = ap_client_counts.entry(b.clone()).or_insert(0);
                *cnt = cnt.saturating_add(1);
            }
        }
        for ap in &mut self.report.aps {
            ap.client_count = ap_client_counts.get(&ap.bssid).copied().unwrap_or(0);
        }

        // Rogue AP / same-name multiple BSSID alerts (grouped by raw SSID bytes).
        let mut order: Vec<Vec<u8>> = Vec::new();
        let mut groups: HashMap<Vec<u8>, (String, Vec<usize>)> = HashMap::new();
        for (i, ap) in self.report.aps.iter().enumerate() {
            if ap.ssid.is_empty() {
                continue;
            }
            let raw_key = MacAddr::parse(&ap.bssid)
                .and_then(|mac| self.ap_state.get(&mac))
                .and_then(|s| s.ssid_bytes.clone())
                .unwrap_or_else(|| ap.ssid.as_bytes().to_vec());
            if !groups.contains_key(&raw_key) {
                order.push(raw_key.clone());
                groups.insert(raw_key.clone(), (ap.ssid.clone(), Vec::new()));
            }
            if let Some((_, idxs)) = groups.get_mut(&raw_key) {
                idxs.push(i);
            }
        }
        let mut alerts = Vec::new();
        for raw_key in order {
            let Some((ssid, idxs)) = groups.get(&raw_key) else {
                continue;
            };
            if idxs.len() < 2 {
                continue;
            }
            let mut bssids = Vec::with_capacity(idxs.len());
            let mut enc_set: HashSet<String> = HashSet::new();
            let mut enc_labels: Vec<&'static str> = Vec::new();
            for &i in idxs {
                let ap = &self.report.aps[i];
                bssids.push(ap.bssid.clone());
                let label = ap.encryption.label();
                if enc_set.insert(label.to_string()) {
                    enc_labels.push(label);
                }
            }
            let mixed = enc_set.len() > 1;
            let severity = if mixed { "high" } else { "medium" }.to_string();
            let detail = format!(
                "SSID `{ssid}` 对应 {} 个不同 BSSID（{}），加密方式：{}",
                bssids.len(),
                bssids.join(", "),
                enc_labels.join("/")
            );
            alerts.push(RogueApAlert {
                ssid: ssid.clone(),
                bssids,
                mixed_encryption: mixed,
                severity,
                detail,
            });
        }
        self.report.rogue_aps = alerts;

        // Finalize .hc22000 after all SSIDs (including hidden resolution) are known.
        let mut ssid_by_bssid: HashMap<MacAddr, (String, Vec<u8>)> = HashMap::new();
        for ap in &self.report.aps {
            if !ap.ssid.is_empty() {
                let Some(mac) = MacAddr::parse(&ap.bssid) else {
                    continue;
                };
                let raw_bytes = self
                    .ap_state
                    .get(&mac)
                    .and_then(|s| s.ssid_bytes.clone())
                    .unwrap_or_else(|| ap.ssid.as_bytes().to_vec());
                if !raw_bytes.is_empty() {
                    ssid_by_bssid.insert(mac, (ap.ssid.clone(), raw_bytes));
                }
            }
        }
        let mut entries: Vec<Hc22000Entry> = Vec::new();
        let mut seen_lines: HashSet<String> = HashSet::new();

        for pm in &self.pending_pmkids {
            let Some((ssid, raw_ssid)) = ssid_by_bssid.get(&pm.bssid) else {
                continue;
            };
            if raw_ssid.is_empty() {
                continue;
            }
            let bssid_hex = pm.bssid.hex_no_colon();
            let sta_hex = pm.sta.hex_no_colon();
            let essid_hex = hex::encode(raw_ssid);
            let line = format!(
                "WPA*01*{}*{}*{}*{}***",
                pm.pmkid_hex, bssid_hex, sta_hex, essid_hex
            );
            if entries.len() >= MAX_HC22000_LINES {
                self.report.hc22000_truncated = true;
                break;
            }
            if !seen_lines.insert(line.clone()) {
                continue;
            }
            entries.push(Hc22000Entry {
                kind: Hc22000Kind::Pmkid,
                bssid: pm.bssid.format(),
                sta_mac: pm.sta.format(),
                ssid: ssid.clone(),
                line,
                message_pair: None,
                packet_numbers: vec![pm.packet],
            });
        }

        let mut hs_keys: Vec<(MacAddr, MacAddr, u32)> = self.handshakes.keys().copied().collect();
        hs_keys.sort();
        let mut hc_truncated = self.report.hc22000_truncated;
        'outer: for (bssid, sta, epoch) in hs_keys {
            let Some(state) = self.handshakes.get(&(bssid, sta, epoch)) else {
                continue;
            };
            let Some((ssid, raw_ssid)) = ssid_by_bssid.get(&bssid) else {
                continue;
            };
            if raw_ssid.is_empty() {
                continue;
            }
            let bssid_hex = bssid.hex_no_colon();
            let sta_hex = sta.hex_no_colon();
            let essid_hex = hex::encode(raw_ssid);
            for m2 in &state.m2 {
                if !m2.mic_nonzero {
                    continue;
                }
                let m1_match = state.m1.iter().rev().find(|m1| {
                    m1.replay == m2.replay && m1.nonce_nonzero && m2.packet >= m1.packet
                });
                let m3_match = if m1_match.is_some() {
                    None
                } else {
                    let expected_replay = m2.replay.checked_add(1);
                    state.m3.iter().find(|m3| {
                        Some(m3.replay) == expected_replay
                            && m3.nonce_nonzero
                            && m3.packet >= m2.packet
                    })
                };
                let (auth, supp, msg_pair) = match (m1_match, m3_match) {
                    (Some(m1), _) => (m1, m2, 0x00u8),
                    (None, Some(m3)) => (m3, m2, 0x02u8),
                    _ => continue,
                };
                let line = format!(
                    "WPA*02*{}*{}*{}*{}*{}*{}*{:02x}",
                    supp.mic_hex,
                    bssid_hex,
                    sta_hex,
                    essid_hex,
                    auth.nonce_hex,
                    supp.eapol_zeroed_hex,
                    msg_pair
                );
                if entries.len() >= MAX_HC22000_LINES {
                    hc_truncated = true;
                    break 'outer;
                }
                if !seen_lines.insert(line.clone()) {
                    continue;
                }
                let mut pnums = vec![auth.packet, supp.packet];
                pnums.sort_unstable();
                pnums.dedup();
                entries.push(Hc22000Entry {
                    kind: Hc22000Kind::EapolHandshake,
                    bssid: bssid.format(),
                    sta_mac: sta.format(),
                    ssid: ssid.clone(),
                    line,
                    message_pair: Some(msg_pair),
                    packet_numbers: pnums,
                });
            }
        }
        self.report.hc22000_truncated = hc_truncated;
        self.report.hc22000_entries = entries;
        self.report
    }
}

/// Analyze IEEE 802.11 packets in a capture index.
pub fn analyze_wifi(index: &CaptureIndex) -> Result<WifiReport, CoreError> {
    analyze_wifi_cancellable(index, None)
}

/// Cancellable variant of [`analyze_wifi`].
pub fn analyze_wifi_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Result<WifiReport, CoreError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Ok(WifiReport {
            cancelled: true,
            ..Default::default()
        });
    }
    let mut analyzer = Analyzer::new(index, cancel);
    let mut cap_file = match index.open_verified_capture_file() {
        Ok(file) => file,
        Err(err) => {
            analyzer.report.io_error = Some(err.to_string());
            return Err(CoreError::Io(err));
        }
    };
    let mut scratch: Vec<u8> = Vec::new();
    for idx in 0..index.packets.len() {
        if idx & 63 == 0 && analyzer.cancelled() {
            break;
        }
        analyzer.process_packet(&mut cap_file, &mut scratch, idx);
    }
    Ok(analyzer.finalize())
}

/// Render `.hc22000` lines, one per entry, newline terminated; empty when no entries.
pub fn render_hc22000(report: &WifiReport) -> String {
    if report.hc22000_entries.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for entry in &report.hc22000_entries {
        out.push_str(&entry.line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CaptureFormat, CaptureIndex, CaptureStats, NO_STREAM, PacketRecord, ReassemblyConfig,
    };
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn build_wifi_index(packets: Vec<(u16, Vec<u8>)>) -> CaptureIndex {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path: PathBuf = std::env::temp_dir().join(format!(
            "futilewire_wifi_test_{}_{}.cap",
            std::process::id(),
            n
        ));
        let mut file = std::fs::File::create(&path).expect("create temp capture");
        let mut records = Vec::new();
        let mut offset = 0u64;
        for (i, (link_type, bytes)) in packets.iter().enumerate() {
            file.write_all(bytes).expect("write packet");
            records.push(PacketRecord {
                file_offset: offset,
                ts_rel_us: i as i64,
                caplen: bytes.len() as u32,
                origlen: bytes.len() as u32,
                stream_id: NO_STREAM,
                proto_flags: 0,
                link_type: *link_type,
            });
            offset += bytes.len() as u64;
        }
        let count = packets.len();
        CaptureIndex {
            path,
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: records,
            dir_b2a: vec![0u8; count.div_ceil(8)],
            streams: Vec::new(),
            meta: HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            stream_packets: Vec::new(),
            ts_missing: vec![0u8; count.div_ceil(8)],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: ReassemblyConfig::default().max_global_bytes,
            capture_identity: None,
        }
    }

    fn radiotap(flags: Option<u8>, freq: Option<u16>, rssi: Option<i8>) -> Vec<u8> {
        let mut present: u32 = 0;
        if flags.is_some() {
            present |= 1 << 1;
        }
        if freq.is_some() {
            present |= 1 << 3;
        }
        if rssi.is_some() {
            present |= 1 << 5;
        }
        let mut body = Vec::new();
        if let Some(f) = flags {
            body.push(f);
        }
        if let Some(freq) = freq {
            if body.len() % 2 != 0 {
                body.push(0);
            }
            body.extend_from_slice(&freq.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
        }
        if let Some(r) = rssi {
            body.push(r as u8);
        }
        let hdr_len = 8 + body.len();
        let mut out = Vec::new();
        out.push(0);
        out.push(0);
        out.extend_from_slice(&(hdr_len as u16).to_le_bytes());
        out.extend_from_slice(&present.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn mac_bytes(mac: &str) -> [u8; 6] {
        let parts: Vec<u8> = mac
            .split(':')
            .map(|p| u8::from_str_radix(p, 16).expect("hex mac"))
            .collect();
        [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]]
    }

    fn mgmt_frame(
        subtype: u8,
        flags: u8,
        addr1: &str,
        addr2: &str,
        addr3: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        let fc: u16 = (((subtype & 0xf) as u16) << 4) | ((flags as u16) << 8);
        f.extend_from_slice(&fc.to_le_bytes());
        f.extend_from_slice(&[0, 0]); // duration
        f.extend_from_slice(&mac_bytes(addr1));
        f.extend_from_slice(&mac_bytes(addr2));
        f.extend_from_slice(&mac_bytes(addr3));
        f.extend_from_slice(&[0, 0]); // seq ctrl
        f.extend_from_slice(body);
        f
    }

    fn beacon_body(ssid: &[u8], channel: u8, privacy: bool, rsn: Option<&[u8]>) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0u8; 8]); // timestamp
        b.extend_from_slice(&100u16.to_le_bytes()); // interval
        let cap: u16 = if privacy { 0x0010 } else { 0 };
        b.extend_from_slice(&cap.to_le_bytes());
        // SSID IE
        b.push(0);
        b.push(ssid.len() as u8);
        b.extend_from_slice(ssid);
        // DS channel
        b.push(3);
        b.push(1);
        b.push(channel);
        if let Some(r) = rsn {
            b.push(48);
            b.push(r.len() as u8);
            b.extend_from_slice(r);
        }
        b
    }

    fn rsn_ie(akm_types: &[u8], pmkids: &[[u8; 16]]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // group CCMP
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // pairwise CCMP
        v.extend_from_slice(&(akm_types.len() as u16).to_le_bytes());
        for &t in akm_types {
            v.extend_from_slice(&[0x00, 0x0f, 0xac, t]);
        }
        v.extend_from_slice(&0u16.to_le_bytes()); // capabilities
        v.extend_from_slice(&(pmkids.len() as u16).to_le_bytes());
        for pm in pmkids {
            v.extend_from_slice(pm);
        }
        v
    }

    fn data_frame(
        to_ds: bool,
        from_ds: bool,
        addr1: &str,
        addr2: &str,
        addr3: &str,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        let mut flags = 0u8;
        if to_ds {
            flags |= 0x01;
        }
        if from_ds {
            flags |= 0x02;
        }
        let fc: u16 = (2u16 << 2) | ((flags as u16) << 8);
        f.extend_from_slice(&fc.to_le_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&mac_bytes(addr1));
        f.extend_from_slice(&mac_bytes(addr2));
        f.extend_from_slice(&mac_bytes(addr3));
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn llc_snap_eapol(eapol: &[u8]) -> Vec<u8> {
        let mut v = vec![0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e];
        v.extend_from_slice(eapol);
        v
    }

    fn eapol_key_frame(
        desc_type: u8,
        key_info: u16,
        replay: u64,
        nonce: [u8; 32],
        mic: [u8; 16],
        key_data: &[u8],
    ) -> Vec<u8> {
        let mut key = Vec::new();
        key.push(desc_type);
        key.extend_from_slice(&key_info.to_be_bytes());
        key.extend_from_slice(&16u16.to_be_bytes()); // key len
        key.extend_from_slice(&replay.to_be_bytes());
        key.extend_from_slice(&nonce);
        key.extend_from_slice(&[0u8; 16]); // iv
        key.extend_from_slice(&[0u8; 8]); // rsc
        key.extend_from_slice(&[0u8; 8]); // key id
        key.extend_from_slice(&mic);
        key.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
        key.extend_from_slice(key_data);
        let mut out = Vec::new();
        out.push(2); // EAPOL version
        out.push(3); // EAPOL-Key
        out.extend_from_slice(&(key.len() as u16).to_be_bytes());
        out.extend_from_slice(&key);
        out
    }

    const AP: &str = "aa:bb:cc:dd:ee:01";
    const STA: &str = "12:22:33:44:55:66";
    const BCAST: &str = "ff:ff:ff:ff:ff:ff";

    #[test]
    fn radiotap_meta_and_fcs_strip() {
        let mut rt = radiotap(Some(0x10), Some(2437), Some(-42));
        let body = beacon_body(b"corp-net", 6, true, Some(&rsn_ie(&[2], &[])));
        let mut frame = mgmt_frame(8, 0, BCAST, AP, AP, &body);
        frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // FCS
        let meta = parse_radiotap_meta(&rt).expect("valid radiotap");
        assert_eq!(meta.freq_mhz, Some(2437));
        assert_eq!(meta.channel, Some(6));
        assert_eq!(meta.rssi_dbm, Some(-42));
        assert!(meta.has_fcs);
        assert_eq!(meta.header_len, rt.len());
        rt.extend_from_slice(&frame);
        let index = build_wifi_index(vec![(127, rt)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.fcs_stripped_packets, 1);
        assert_eq!(report.aps.len(), 1);
        assert_eq!(report.aps[0].ssid, "corp-net");
        assert_eq!(report.aps[0].channel, Some(6));
        assert_eq!(report.aps[0].rssi_last, Some(-42));
        assert_eq!(report.aps[0].encryption, WifiEncryption::Wpa2);
    }

    #[test]
    fn hidden_ssid_resolved_from_probe_response_and_assoc() {
        let hidden_body = beacon_body(&[0u8; 4], 1, true, None);
        let f1 = mgmt_frame(8, 0, BCAST, AP, AP, &hidden_body);
        let probe_body = beacon_body(b"secret-wifi", 1, true, None);
        let f2 = mgmt_frame(5, 0, STA, AP, AP, &probe_body);
        let index = build_wifi_index(vec![(105, f1), (105, f2)]);
        let report = analyze_wifi(&index).expect("analyze");
        let ap = &report.aps[0];
        assert!(ap.hidden);
        assert_eq!(ap.ssid, "secret-wifi");
        assert_eq!(ap.hidden_resolved_from.as_deref(), Some("probe_response"));

        // Hidden beacon followed by assoc request to that BSSID.
        let hidden_body2 = beacon_body(&[0u8; 3], 1, true, None);
        let f3 = mgmt_frame(8, 0, BCAST, AP, AP, &hidden_body2);
        let mut assoc_body = vec![0u8; 4];
        assoc_body.push(0);
        assoc_body.push(9);
        assoc_body.extend_from_slice(b"assoc-net");
        let f4 = mgmt_frame(0, 0, AP, STA, AP, &assoc_body);
        let index2 = build_wifi_index(vec![(105, f3), (105, f4)]);
        let report2 = analyze_wifi(&index2).expect("analyze");
        assert_eq!(report2.aps[0].ssid, "assoc-net");
        assert!(report2.aps[0].hidden);
        assert_eq!(
            report2.aps[0].hidden_resolved_from.as_deref(),
            Some("assoc_request")
        );
    }

    #[test]
    fn rogue_ap_same_ssid_mixed_encryption() {
        let ap2 = "aa:bb:cc:dd:ee:02";
        let b1 = beacon_body(b"evil", 1, false, None); // Open
        let b2 = beacon_body(b"evil", 6, true, Some(&rsn_ie(&[2], &[]))); // WPA2
        let f1 = mgmt_frame(8, 0, BCAST, AP, AP, &b1);
        let f2 = mgmt_frame(8, 0, BCAST, ap2, ap2, &b2);
        let index = build_wifi_index(vec![(105, f1), (105, f2)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.rogue_aps.len(), 1);
        let alert = &report.rogue_aps[0];
        assert_eq!(alert.ssid, "evil");
        assert_eq!(alert.bssids.len(), 2);
        assert!(alert.mixed_encryption);
        assert_eq!(alert.severity, "high");
    }

    #[test]
    fn deauth_events_aggregate() {
        let reason = 7u16.to_le_bytes();
        let f1 = mgmt_frame(12, 0, BCAST, AP, AP, &reason);
        let f2 = mgmt_frame(12, 0, BCAST, AP, AP, &reason);
        let f3 = mgmt_frame(10, 0, STA, AP, AP, &3u16.to_le_bytes());
        let index = build_wifi_index(vec![(105, f1), (105, f2), (105, f3)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.total_deauth_frames, 3);
        assert_eq!(report.deauth_events.len(), 2);
        let deauth = report
            .deauth_events
            .iter()
            .find(|e| !e.is_disassoc)
            .expect("deauth event");
        assert_eq!(deauth.reason_code, 7);
        assert_eq!(deauth.count, 2);
        assert!(deauth.is_broadcast);
        let ap = &report.aps[0];
        assert_eq!(ap.deauth_count, 2);
        assert_eq!(ap.disassoc_count, 1);
    }

    #[test]
    fn pmkid_hc22000_format_and_dedup() {
        let pmkid = [0x11u8; 16];
        let rsn = rsn_ie(&[2], &[]);
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"pmk-net", 6, true, Some(&rsn)),
        );
        // Assoc request with RSN PMKID list.
        let mut assoc_body = vec![0u8; 4];
        assoc_body.push(0);
        assoc_body.push(7);
        assoc_body.extend_from_slice(b"pmk-net");
        let rsn_assoc = rsn_ie(&[2], &[pmkid]);
        assoc_body.push(48);
        assoc_body.push(rsn_assoc.len() as u8);
        assoc_body.extend_from_slice(&rsn_assoc);
        let assoc1 = mgmt_frame(0, 0, AP, STA, AP, &assoc_body);
        let assoc2 = mgmt_frame(0, 0, AP, STA, AP, &assoc_body);
        let index = build_wifi_index(vec![(105, beacon), (105, assoc1), (105, assoc2)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.hc22000_entries.len(), 1);
        let e = &report.hc22000_entries[0];
        assert_eq!(e.kind, Hc22000Kind::Pmkid);
        assert_eq!(
            e.line,
            format!(
                "WPA*01*{}*aabbccddee01*122233445566*{}***",
                hex::encode(pmkid),
                hex::encode(b"pmk-net")
            )
        );
        let rendered = render_hc22000(&report);
        assert_eq!(rendered, format!("{}\n", e.line));
    }

    #[test]
    fn eapol_m1_m2_handshake_and_m2_m3_fallback() {
        let rsn = rsn_ie(&[2], &[]);
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"hs-net", 6, true, Some(&rsn)),
        );
        let anonce = [0xAAu8; 32];
        let snonce = [0xBBu8; 32];
        let mic = [0xCCu8; 16];
        // M1: ack set, mic clear; includes zero/nonzero PMKID? keep no key data.
        let m1 = eapol_key_frame(2, 0x0080, 5, anonce, [0u8; 16], &[]);
        // M2: ack clear, mic set, secure clear; sent STA -> AP (ToDS).
        let m2 = eapol_key_frame(2, 0x0100, 5, snonce, mic, &[]);
        let f_m1 = data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1));
        let f_m2 = data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2));
        let index = build_wifi_index(vec![
            (105, beacon.clone()),
            (105, f_m1),
            (105, f_m2.clone()),
        ]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.hc22000_entries.len(), 1);
        let e = &report.hc22000_entries[0];
        assert_eq!(e.kind, Hc22000Kind::EapolHandshake);
        assert_eq!(e.message_pair, Some(0x00));
        let expected_line = format!(
            "WPA*02*{}*aabbccddee01*122233445566*{}*{}*{}*00",
            hex::encode(mic),
            hex::encode(b"hs-net"),
            hex::encode(anonce),
            hex::encode({
                let mut raw = m2.clone();
                for b in &mut raw[81..97] {
                    *b = 0;
                }
                raw
            })
        );
        assert_eq!(e.line, expected_line);
        assert_eq!(render_hc22000(&report), format!("{expected_line}\n"));

        // Fallback M2 + M3 only.
        let m3_mic = [0xDDu8; 16];
        let m3 = eapol_key_frame(2, 0x0080 | 0x0100 | 0x0040, 6, anonce, m3_mic, &[]);
        let f_m3 = data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m3));
        let index2 = build_wifi_index(vec![
            (105, beacon.clone()),
            (105, f_m2.clone()),
            (105, f_m3),
        ]);
        let report2 = analyze_wifi(&index2).expect("analyze");
        assert_eq!(report2.hc22000_entries.len(), 1);
        let e2 = &report2.hc22000_entries[0];
        assert_eq!(e2.message_pair, Some(0x02));
        assert!(
            e2.line
                .starts_with(&format!("WPA*02*{}*", hex::encode(mic)))
        );
        assert!(e2.line.ends_with("02"));
    }

    #[test]
    fn handshake_before_beacon_delayed_ssid() {
        let anonce = [0x12u8; 32];
        let snonce = [0x34u8; 32];
        let mic = [0x56u8; 16];
        let m1 = eapol_key_frame(2, 0x0080, 9, anonce, [0u8; 16], &[]);
        let m2 = eapol_key_frame(2, 0x0100, 9, snonce, mic, &[]);
        let f_m1 = data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1));
        let f_m2 = data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2));
        // Beacon comes last.
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"late-ssid", 11, true, None),
        );
        let index = build_wifi_index(vec![(105, f_m1), (105, f_m2), (105, beacon)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.hc22000_entries.len(), 1);
        assert_eq!(report.hc22000_entries[0].ssid, "late-ssid");
        assert!(
            report.hc22000_entries[0]
                .line
                .contains(&hex::encode(b"late-ssid"))
        );
    }

    #[test]
    fn m1_kde_pmkid_produces_pmkid_line() {
        let pmkid = [0x77u8; 16];
        let mut kde = vec![0xdd, 20, 0x00, 0x0f, 0xac, 0x04];
        kde.extend_from_slice(&pmkid);
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"kde-net", 6, true, Some(&rsn_ie(&[2], &[]))),
        );
        let m1 = eapol_key_frame(2, 0x0080, 1, [0x99u8; 32], [0u8; 16], &kde);
        let f_m1 = data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1));
        let index = build_wifi_index(vec![(105, beacon), (105, f_m1)]);
        let report = analyze_wifi(&index).expect("analyze");
        let pm = report
            .hc22000_entries
            .iter()
            .find(|e| e.kind == Hc22000Kind::Pmkid)
            .expect("pmkid entry");
        assert_eq!(
            pm.line,
            format!(
                "WPA*01*{}*aabbccddee01*122233445566*{}***",
                hex::encode(pmkid),
                hex::encode(b"kde-net")
            )
        );
    }

    #[test]
    fn malformed_radiotap_is_skipped_without_panic() {
        let index = build_wifi_index(vec![
            (127, vec![0u8; 4]),
            (127, vec![1, 0, 8, 0, 0, 0, 0, 0]),
            (105, vec![0x80]),
            (105, vec![]),
        ]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.total_wifi_packets, 0);
        assert!(render_hc22000(&report).is_empty());
    }

    #[test]
    fn complete_handshake_survives_later_incomplete_m1() {
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"keep-net", 6, true, Some(&rsn_ie(&[2], &[]))),
        );
        let anonce = [0x11u8; 32];
        let mic = [0x22u8; 16];
        let m1 = eapol_key_frame(2, 0x0080, 5, anonce, [0u8; 16], &[]);
        let m2 = eapol_key_frame(2, 0x0100, 5, [0x33u8; 32], mic, &[]);
        // A later incomplete M1 with a different replay/nonce must not overwrite round 1.
        let m1_later = eapol_key_frame(2, 0x0080, 6, [0x44u8; 32], [0u8; 16], &[]);
        let index = build_wifi_index(vec![
            (105, beacon),
            (
                105,
                data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1)),
            ),
            (
                105,
                data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2)),
            ),
            (
                105,
                data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1_later)),
            ),
        ]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.hc22000_entries.len(), 1);
        let line = &report.hc22000_entries[0].line;
        assert!(line.contains(&hex::encode(mic)), "line={line}");
        assert!(line.contains(&hex::encode(anonce)), "line={line}");
        assert!(!line.contains(&hex::encode([0x44u8; 32])));
        assert_eq!(report.hc22000_entries[0].message_pair, Some(0x00));
    }

    #[test]
    fn interleaved_multi_round_handshakes_match_by_replay_without_cross_pairing() {
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"multi-net", 6, true, Some(&rsn_ie(&[2], &[]))),
        );
        let nonce_a = [0xA1u8; 32];
        let nonce_b = [0xB2u8; 32];
        let mic_a = [0xC3u8; 16];
        let mic_b = [0xD4u8; 16];
        let m1_a = eapol_key_frame(2, 0x0080, 10, nonce_a, [0u8; 16], &[]);
        let m1_b = eapol_key_frame(2, 0x0080, 11, nonce_b, [0u8; 16], &[]);
        let m2_a = eapol_key_frame(2, 0x0100, 10, [0x01u8; 32], mic_a, &[]);
        let m2_b = eapol_key_frame(2, 0x0100, 11, [0x02u8; 32], mic_b, &[]);
        let mic_c = [0xE5u8; 16];
        let m2_c = eapol_key_frame(2, 0x0100, 20, [0x03u8; 32], mic_c, &[]);
        let nonce_c = [0xF6u8; 32];
        let m3_c = eapol_key_frame(2, 0x0080 | 0x0100 | 0x0040, 21, nonce_c, [0x77u8; 16], &[]);
        let index = build_wifi_index(vec![
            (105, beacon),
            (
                105,
                data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1_a)),
            ),
            (
                105,
                data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1_b)),
            ),
            (
                105,
                data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2_a)),
            ),
            (
                105,
                data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2_b)),
            ),
            (
                105,
                data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&m2_c)),
            ),
            (
                105,
                data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m3_c)),
            ),
        ]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(
            report.hc22000_entries.len(),
            3,
            "{:?}",
            report.hc22000_entries
        );
        let line_a = report
            .hc22000_entries
            .iter()
            .find(|e| e.line.contains(&hex::encode(mic_a)))
            .expect("round A entry");
        assert!(line_a.line.contains(&hex::encode(nonce_a)));
        assert!(!line_a.line.contains(&hex::encode(nonce_b)));
        assert_eq!(line_a.message_pair, Some(0x00));
        let line_b = report
            .hc22000_entries
            .iter()
            .find(|e| e.line.contains(&hex::encode(mic_b)))
            .expect("round B entry");
        assert!(line_b.line.contains(&hex::encode(nonce_b)));
        assert!(!line_b.line.contains(&hex::encode(nonce_a)));
        assert_eq!(line_b.message_pair, Some(0x00));
        let line_c = report
            .hc22000_entries
            .iter()
            .find(|e| e.line.contains(&hex::encode(mic_c)))
            .expect("round C M2+M3 entry");
        assert!(line_c.line.contains(&hex::encode(nonce_c)));
        assert_eq!(line_c.message_pair, Some(0x02));
    }

    #[test]
    fn truncated_eapol_or_key_data_does_not_emit_hc22000() {
        let beacon = mgmt_frame(
            8,
            0,
            BCAST,
            AP,
            AP,
            &beacon_body(b"trunc-net", 6, true, Some(&rsn_ie(&[2], &[]))),
        );
        let m1 = eapol_key_frame(2, 0x0080, 5, [0x12u8; 32], [0u8; 16], &[]);
        let valid_m2 = eapol_key_frame(2, 0x0100, 5, [0x34u8; 32], [0x56u8; 16], &[]);
        // Declared EAPOL length larger than captured bytes.
        let mut truncated_m2 = valid_m2.clone();
        truncated_m2.pop();
        assert!(
            truncated_m2.len()
                < 4 + u16::from_be_bytes([truncated_m2[2], truncated_m2[3]]) as usize
        );

        // Declared Key Data length larger than EAPOL body.
        let mut bad_kd_m2 = valid_m2;
        bad_kd_m2[97] = 0x01;
        bad_kd_m2[98] = 0x00;

        for bad_m2 in [truncated_m2, bad_kd_m2] {
            let index = build_wifi_index(vec![
                (105, beacon.clone()),
                (
                    105,
                    data_frame(false, true, STA, AP, AP, &llc_snap_eapol(&m1)),
                ),
                (
                    105,
                    data_frame(true, false, AP, STA, AP, &llc_snap_eapol(&bad_m2)),
                ),
            ]);
            let report = analyze_wifi(&index).expect("analyze");
            assert!(
                report.hc22000_entries.is_empty(),
                "truncated frame must not emit hc22000: {:?}",
                report.hc22000_entries
            );
            assert!(render_hc22000(&report).is_empty());
        }
    }

    #[test]
    fn pmkid_dedup_and_hard_cap_happen_during_collection() {
        let index = build_wifi_index(vec![]);
        let mut analyzer = Analyzer::new(&index, None);
        let duplicate = [0x11u8; 16];
        for pkt in 0..100 {
            analyzer.record_pmkid(AP, STA, duplicate, pkt);
        }
        assert_eq!(analyzer.pending_pmkids.len(), 1);
        for i in 0..(MAX_WIFI_PMKIDS + 64) {
            let mut pm = [0u8; 16];
            pm[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            pm[8] = 0x5a;
            analyzer.record_pmkid(AP, STA, pm, i as u32);
        }
        assert_eq!(analyzer.pending_pmkids.len(), MAX_WIFI_PMKIDS);
        assert_eq!(analyzer.pmkid_seen.len(), MAX_WIFI_PMKIDS);
        assert!(analyzer.report.hc22000_truncated);
    }

    #[test]
    fn non_utf8_binary_ssid_preserves_raw_bytes_in_hc22000_and_rogue_grouping() {
        let raw_a = b"\xff\xfe\x80lab";
        let raw_b = b"\xfd\xfe\x80lab";
        let bssid_b = "02:00:00:00:00:99";
        let pmkid = [0x42u8; 16];
        let rsn = rsn_ie(&[2], &[pmkid]);
        let beacon_a = mgmt_frame(
            8,
            0,
            "ff:ff:ff:ff:ff:ff",
            AP,
            AP,
            &beacon_body(raw_a, 6, true, Some(&rsn)),
        );
        let beacon_b = mgmt_frame(
            8,
            0,
            "ff:ff:ff:ff:ff:ff",
            bssid_b,
            bssid_b,
            &beacon_body(raw_b, 11, true, Some(&rsn)),
        );
        let mut assoc_body = vec![0u8; 4];
        assoc_body.push(0);
        assoc_body.push(raw_a.len() as u8);
        assoc_body.extend_from_slice(raw_a);
        assoc_body.push(48);
        assoc_body.push(rsn.len() as u8);
        assoc_body.extend_from_slice(&rsn);
        let assoc = mgmt_frame(0, 0, AP, STA, AP, &assoc_body);
        let index = build_wifi_index(vec![(105, beacon_a), (105, beacon_b), (105, assoc)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert!(
            report.rogue_aps.is_empty(),
            "distinct non-UTF-8 SSIDs must not collide on U+FFFD: {:?}",
            report.rogue_aps
        );
        assert_eq!(report.hc22000_entries.len(), 1);
        let essid_hex = hex::encode(raw_a);
        assert!(
            report.hc22000_entries[0]
                .line
                .ends_with(&format!("*{essid_hex}***")),
            "expected raw essid hex {essid_hex}, got {}",
            report.hc22000_entries[0].line
        );
    }

    #[test]
    fn push_bounded_frame_eviction_reclaims_est_bytes() {
        let mut q = VecDeque::new();
        let mut freed = 0usize;
        for i in 0..12 {
            freed += push_bounded_frame(
                &mut q,
                HsFrame {
                    replay: i,
                    nonce_hex: String::new(),
                    nonce_nonzero: false,
                    mic_hex: String::new(),
                    mic_nonzero: false,
                    eapol_zeroed_hex: String::new(),
                    packet: i as u32,
                    est_bytes: 500,
                },
            );
        }
        assert_eq!(q.len(), MAX_HANDSHAKE_SLOTS_PER_PAIR);
        assert_eq!(freed, (12 - MAX_HANDSHAKE_SLOTS_PER_PAIR) * 500);
    }

    #[test]
    fn group_macs_filtered_and_assoc_only_ap_not_hidden() {
        let zero_mac = "00:00:00:00:00:00";
        let mcast_mac = "01:00:5e:00:00:01";
        let rsn = rsn_ie(&[2], &[]);
        let bad_beacon = mgmt_frame(
            8,
            0,
            BCAST,
            mcast_mac,
            mcast_mac,
            &beacon_body(b"evil", 1, true, Some(&rsn)),
        );
        let bad_deauth = mgmt_frame(12, 0, BCAST, mcast_mac, zero_mac, &7u16.to_le_bytes());
        let mut assoc_body = vec![0u8; 4];
        assoc_body.extend_from_slice(&[0x00, 6]);
        assoc_body.extend_from_slice(b"normal");
        let assoc = mgmt_frame(0, 0, AP, STA, AP, &assoc_body);

        let index = build_wifi_index(vec![(105, bad_beacon), (105, bad_deauth), (105, assoc)]);
        let report = analyze_wifi(&index).expect("analyze");
        assert_eq!(report.total_deauth_frames, 0);
        assert_eq!(report.aps.len(), 1);
        assert_eq!(report.aps[0].ssid, "normal");
        assert!(!report.aps[0].hidden);
        assert!(report.aps[0].hidden_resolved_from.is_none());
    }

    #[test]
    fn missing_capture_file_returns_io_error() {
        let mut index = build_wifi_index(vec![(105, mgmt_frame(12, 0, BCAST, AP, AP, &[7, 0]))]);
        let _ = std::fs::remove_file(&index.path);
        index.path = std::env::temp_dir().join("futilewire_definitely_missing_wifi.pcap");
        assert!(analyze_wifi(&index).is_err());
    }

    #[test]
    fn global_epoch_floor_advances_past_existing_per_pair_epochs() {
        let index = build_wifi_index(Vec::new());
        let mut a = Analyzer::new(&index, None);
        let ap = MacAddr::parse(AP).expect("ap mac");
        let sta = MacAddr::parse(STA).expect("sta mac");
        let pair = (ap, sta);
        a.handshake_epochs.insert(pair, 3);
        let before = a
            .handshake_epochs
            .get(&pair)
            .copied()
            .unwrap_or(0)
            .saturating_add(a.broadcast_epochs.get(&ap).copied().unwrap_or(0))
            .saturating_add(a.global_epoch_floor);
        // Simulate epoch table saturation on deauth:
        a.global_epoch_floor = a.global_epoch_floor.saturating_add(1);
        let after = a
            .handshake_epochs
            .get(&pair)
            .copied()
            .unwrap_or(0)
            .saturating_add(a.broadcast_epochs.get(&ap).copied().unwrap_or(0))
            .saturating_add(a.global_epoch_floor);
        assert!(after > before, "before={before} after={after}");
    }
}
