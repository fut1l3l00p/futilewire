//! Pure-Rust Bluetooth HCI / L2CAP / ATT / RFCOMM / OBEX analysis.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::extract::{ExtractedArtifact, build_obex_artifact};
use crate::model::{CaptureFormat, CaptureIndex, NO_STREAM, linktype};

pub const MAX_BT_DEVICES: usize = 1024;
pub const MAX_BT_ADV_REPORTS: usize = 2048;
pub const MAX_BT_ATT_HANDLES: usize = 512;
pub const MAX_BT_ATT_STREAM_BYTES: usize = 64 * 1024;
pub const MAX_BT_RFCOMM_CHANNELS: usize = 128;
pub const MAX_BT_RFCOMM_STREAM_BYTES: usize = 64 * 1024;
pub const MAX_BT_OBEX_FILES: usize = 64;
pub const MAX_BT_OBEX_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BT_OBEX_GLOBAL_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_BT_HID_REPORTS: usize = 512;
pub const MAX_BT_L2CAP_REASM_BYTES: usize = 128 * 1024;
const MAX_BT_OBEX_STREAM_BUFFER_BYTES: usize = 256 * 1024;
const MAX_BT_OBEX_STREAM_BUFFER_GLOBAL_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtDevice {
    pub address: String,
    pub name: Option<String>,
    pub addr_type: Option<String>,
    pub rssi_min: Option<i8>,
    pub rssi_max: Option<i8>,
    pub rssi_last: Option<i8>,
    pub service_uuids: Vec<String>,
    pub manufacturer_ids: Vec<String>,
    pub adv_count: u64,
    pub is_ble: bool,
    pub first_packet: u32,
    pub last_packet: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtAdvReport {
    pub packet_number: u32,
    pub address: String,
    pub event_type: u8,
    pub rssi: Option<i8>,
    pub local_name: Option<String>,
    pub service_uuids: Vec<String>,
    pub manufacturer_hex: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BtAttHandleSummary {
    pub conn_handle: u16,
    pub peer_addr: Option<String>,
    pub att_handle: u16,
    pub read_count: u64,
    pub write_count: u64,
    pub notify_count: u64,
    pub indicate_count: u64,
    pub total_bytes: u64,
    pub first_packet: u32,
    pub last_packet: u32,
    pub sample_hex: String,
    pub ascii_preview: String,
    pub concat_truncated: bool,
    #[serde(skip)]
    pub concat_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtRfcommChannel {
    pub conn_handle: u16,
    pub peer_addr: Option<String>,
    pub dlci: u8,
    pub direction_tx_bytes: u64,
    pub direction_rx_bytes: u64,
    pub frame_count: u64,
    pub first_packet: u32,
    pub last_packet: u32,
    pub ascii_preview: String,
    pub sample_hex: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtHidReport {
    pub packet_number: u32,
    pub conn_handle: u16,
    pub source: String,
    pub data_hex: String,
    pub len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtObexFile {
    pub artifact: ExtractedArtifact,
    pub source_proto: String,
    pub conn_handle: u16,
    pub dlci: Option<u8>,
    pub packet_number: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BtReport {
    pub total_bt_packets: u64,
    pub hci_cmd_packets: u64,
    pub hci_event_packets: u64,
    pub hci_acl_packets: u64,
    pub hci_sco_packets: u64,
    pub l2cap_packets: u64,
    pub att_packets: u64,
    pub rfcomm_packets: u64,
    pub obex_packets: u64,
    pub hid_packets: u64,
    pub devices: Vec<BtDevice>,
    pub adv_reports: Vec<BtAdvReport>,
    pub att_handles: Vec<BtAttHandleSummary>,
    pub rfcomm_channels: Vec<BtRfcommChannel>,
    pub obex_files: Vec<BtObexFile>,
    pub hid_reports: Vec<BtHidReport>,
    pub devices_truncated: bool,
    pub adv_truncated: bool,
    pub att_truncated: bool,
    pub rfcomm_truncated: bool,
    pub obex_truncated: bool,
    pub hid_truncated: bool,
    pub tshark_enriched: bool,
    pub notes: Vec<String>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub read_errors: u64,
    #[serde(default)]
    pub io_error: Option<String>,
}

fn format_addr(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(17);
    for (i, b) in bytes.iter().rev().enumerate() {
        if i > 0 {
            s.push(':');
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn addr_type_label(t: u8) -> String {
    match t {
        0 => "public".to_string(),
        1 => "random".to_string(),
        2 => "public_identity".to_string(),
        3 => "random_identity".to_string(),
        _ => "unknown".to_string(),
    }
}

fn uuid16_string(u: u16) -> String {
    format!("{u:08x}-0000-1000-8000-00805f9b34fb")
}

fn uuid32_string(u: u32) -> String {
    format!("{u:08x}-0000-1000-8000-00805f9b34fb")
}

fn uuid128_string(bytes: &[u8]) -> String {
    let mut b = [0u8; 16];
    for (i, v) in bytes.iter().take(16).enumerate() {
        b[15 - i] = *v;
    }
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Recognize a 16-bit Bluetooth SIG assigned UUID expanded into the 128-bit
/// Bluetooth Base UUID (`0000xxxx-0000-1000-8000-00805f9b34fb`), accepting
/// both wire little-endian order and big-endian textual order.
fn uuid_is_base16(uuid: &[u8], short: u16) -> bool {
    if uuid.len() != 16 {
        return false;
    }
    let base_be: [u8; 16] = [
        0x00,
        0x00,
        (short >> 8) as u8,
        short as u8,
        0x00,
        0x00,
        0x10,
        0x00,
        0x80,
        0x00,
        0x00,
        0x80,
        0x5f,
        0x9b,
        0x34,
        0xfb,
    ];
    if uuid == &base_be[..] {
        return true;
    }
    if uuid.iter().rev().copied().eq(base_be.iter().copied()) {
        return true;
    }
    uuid[0..4] == [(short & 0xff) as u8, (short >> 8) as u8, 0, 0] && uuid[4..] == base_be[4..]
}

fn is_char_decl_uuid(uuid: &[u8]) -> bool {
    uuid == [0x03, 0x28] || uuid == [0x28, 0x03] || uuid_is_base16(uuid, 0x2803)
}

fn is_hid_report_uuid(uuid: &[u8]) -> bool {
    uuid == [0x4d, 0x2a] || uuid == [0x2a, 0x4d] || uuid_is_base16(uuid, 0x2a4d)
}

#[derive(Default)]
struct AdvData {
    local_name: Option<String>,
    service_uuids: Vec<String>,
    manufacturer_ids: Vec<String>,
    manufacturer_hex: Option<String>,
}

fn parse_ad_structures(data: &[u8]) -> AdvData {
    let mut out = AdvData::default();
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos < data.len() && guard < 128 {
        guard += 1;
        let len = data[pos] as usize;
        if len == 0 {
            break;
        }
        if pos + 1 + len > data.len() {
            break;
        }
        let ad_type = data[pos + 1];
        let val = &data[pos + 2..pos + 1 + len];
        match ad_type {
            0x08 | 0x09 => {
                let name = String::from_utf8_lossy(val).trim_matches('\0').to_string();
                if !name.is_empty() {
                    out.local_name = Some(name);
                }
            }
            0x02 | 0x03 => {
                for chunk in val.as_chunks::<2>().0 {
                    let u = u16::from_le_bytes(*chunk);
                    out.service_uuids.push(uuid16_string(u));
                }
            }
            0x04 | 0x05 => {
                for chunk in val.as_chunks::<4>().0 {
                    let u = u32::from_le_bytes(*chunk);
                    out.service_uuids.push(uuid32_string(u));
                }
            }
            0x06 | 0x07 => {
                for chunk in val.as_chunks::<16>().0 {
                    out.service_uuids.push(uuid128_string(chunk));
                }
            }
            0xff => {
                if val.len() >= 2 {
                    let cid = u16::from_le_bytes([val[0], val[1]]);
                    out.manufacturer_ids.push(format!("0x{cid:04x}"));
                }
                if out.manufacturer_hex.is_none() {
                    out.manufacturer_hex = Some(hex::encode(val));
                }
            }
            _ => {}
        }
        pos += 1 + len;
    }
    out
}

struct L2capReasm {
    buf: Vec<u8>,
    expected: usize,
    cid: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ObexKey {
    Rfcomm(u16, u8),
    L2cap(u16, u16),
}

impl ObexKey {
    fn conn_handle(self) -> u16 {
        match self {
            Self::Rfcomm(conn, _) | Self::L2cap(conn, _) => conn,
        }
    }
}

#[derive(Default)]
struct ObexDirState {
    buf: Vec<u8>,
    filename: Option<String>,
    declared_mime: String,
    body: Vec<u8>,
    truncated: bool,
}

impl ObexDirState {
    fn clear_semantic(&mut self) -> usize {
        let freed = self.body.len();
        self.filename = None;
        self.declared_mime.clear();
        self.body.clear();
        self.truncated = false;
        freed
    }
}

struct ObexState {
    tx: ObexDirState,
    rx: ObexDirState,
    source_proto: &'static str,
}

impl ObexState {
    fn new(source_proto: &'static str) -> Self {
        Self {
            tx: ObexDirState::default(),
            rx: ObexDirState::default(),
            source_proto,
        }
    }

    fn dir_mut(&mut self, is_rx: bool) -> &mut ObexDirState {
        if is_rx { &mut self.rx } else { &mut self.tx }
    }

    fn dir_ref(&self, is_rx: bool) -> &ObexDirState {
        if is_rx { &self.rx } else { &self.tx }
    }

    fn total_body_len(&self) -> usize {
        self.tx.body.len().saturating_add(self.rx.body.len())
    }

    fn total_buf_len(&self) -> usize {
        self.tx.buf.len().saturating_add(self.rx.buf.len())
    }
}

struct Analyzer<'a> {
    index: &'a CaptureIndex,
    cancel: Option<&'a AtomicBool>,
    report: BtReport,
    devices: HashMap<String, usize>,
    conn_addr: HashMap<u16, String>,
    l2cap_psm: HashMap<(u16, u16), u16>,
    last_pending_psm: HashMap<u16, u16>,
    l2cap_reasm: HashMap<(u16, bool), L2capReasm>,
    rfcomm_streams: HashMap<(u16, bool), Vec<u8>>,
    rfcomm_index: HashMap<(u16, u8), usize>,
    rfcomm_previews: HashMap<(u16, u8), Vec<u8>>,
    obex_streams: HashMap<ObexKey, ObexState>,
    att_index: HashMap<(u16, u16), usize>,
    att_pending_read: HashMap<u16, u16>,
    att_pending_type: HashMap<u16, u8>, // 0=other, 1=0x2803 char decl, 2=0x2a4d report uuid
    att_hid_handles: HashSet<(u16, u16)>,
    note_251: bool,
    btsnoop_datalink: Option<u32>,
    obex_budget: usize,
    obex_global_bytes: usize,
    obex_stream_buf_bytes: usize,
    sealed_att_rows: HashSet<usize>,
    sealed_rfcomm_rows: HashSet<usize>,
    att_rows_by_conn: HashMap<u16, Vec<usize>>,
    att_keys_by_conn: HashMap<u16, Vec<u16>>,
    rfcomm_keys_by_conn: HashMap<u16, HashSet<u8>>,
    rfcomm_rows_by_conn: HashMap<u16, Vec<usize>>,
    att_hid_by_conn: HashMap<u16, Vec<u16>>,
    l2cap_cids_by_conn: HashMap<u16, HashSet<u16>>,
    obex_keys_by_conn: HashMap<u16, HashSet<ObexKey>>,
    rfcomm_has_fcs: HashMap<(u16, bool), bool>,
}

impl<'a> Analyzer<'a> {
    fn new(index: &'a CaptureIndex, cancel: Option<&'a AtomicBool>, obex_budget: usize) -> Self {
        Self {
            index,
            cancel,
            report: BtReport::default(),
            devices: HashMap::new(),
            conn_addr: HashMap::new(),
            l2cap_psm: HashMap::new(),
            last_pending_psm: HashMap::new(),
            l2cap_reasm: HashMap::new(),
            rfcomm_streams: HashMap::new(),
            rfcomm_index: HashMap::new(),
            rfcomm_previews: HashMap::new(),
            obex_streams: HashMap::new(),
            att_index: HashMap::new(),
            att_pending_read: HashMap::new(),
            att_pending_type: HashMap::new(),
            att_hid_handles: HashSet::new(),
            note_251: false,
            btsnoop_datalink: if index.btsnoop_datalink != 0 {
                Some(index.btsnoop_datalink)
            } else {
                read_btsnoop_datalink(index)
            },
            obex_budget,
            obex_global_bytes: 0,
            obex_stream_buf_bytes: 0,
            sealed_att_rows: HashSet::new(),
            sealed_rfcomm_rows: HashSet::new(),
            att_rows_by_conn: HashMap::new(),
            att_keys_by_conn: HashMap::new(),
            rfcomm_keys_by_conn: HashMap::new(),
            rfcomm_rows_by_conn: HashMap::new(),
            att_hid_by_conn: HashMap::new(),
            l2cap_cids_by_conn: HashMap::new(),
            obex_keys_by_conn: HashMap::new(),
            rfcomm_has_fcs: HashMap::new(),
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn drop_obex_key(&mut self, key: ObexKey) {
        let conn = key.conn_handle();
        if let Some(st) = self.obex_streams.remove(&key) {
            self.obex_global_bytes = self.obex_global_bytes.saturating_sub(st.total_body_len());
            self.obex_stream_buf_bytes = self
                .obex_stream_buf_bytes
                .saturating_sub(st.total_buf_len());
        }
        if let Some(set) = self.obex_keys_by_conn.get_mut(&conn) {
            set.remove(&key);
            if set.is_empty() {
                self.obex_keys_by_conn.remove(&conn);
            }
        }
    }

    fn track_l2cap_cid(&mut self, conn_handle: u16, cid: u16, psm: u16) {
        if self.l2cap_psm.len() >= 1024 && !self.l2cap_psm.contains_key(&(conn_handle, cid)) {
            return;
        }
        self.l2cap_psm.insert((conn_handle, cid), psm);
        self.l2cap_cids_by_conn
            .entry(conn_handle)
            .or_default()
            .insert(cid);
    }

    fn remove_l2cap_cid(&mut self, conn_handle: u16, cid: u16) {
        self.l2cap_psm.remove(&(conn_handle, cid));
        if let Some(set) = self.l2cap_cids_by_conn.get_mut(&conn_handle) {
            set.remove(&cid);
            if set.is_empty() {
                self.l2cap_cids_by_conn.remove(&conn_handle);
            }
        }
        self.drop_obex_key(ObexKey::L2cap(conn_handle, cid));
        for dir in [false, true] {
            if self
                .l2cap_reasm
                .get(&(conn_handle, dir))
                .is_some_and(|r| r.cid == cid)
            {
                self.l2cap_reasm.remove(&(conn_handle, dir));
            }
        }
    }

    fn track_hid_handle(&mut self, conn_handle: u16, handle: u16) {
        if self.att_hid_handles.len() >= 4096
            && !self.att_hid_handles.contains(&(conn_handle, handle))
        {
            self.report.att_truncated = true;
            return;
        }
        if self.att_hid_handles.insert((conn_handle, handle)) {
            self.att_hid_by_conn
                .entry(conn_handle)
                .or_default()
                .push(handle);
        }
    }

    fn clear_conn_state(&mut self, handle: u16) {
        let old_addr = self.conn_addr.remove(&handle);

        if let Some(rows) = self.att_rows_by_conn.remove(&handle) {
            for idx in rows {
                if let Some(row) = self.report.att_handles.get_mut(idx)
                    && row.peer_addr.is_none()
                {
                    row.peer_addr = old_addr.clone();
                }
                self.sealed_att_rows.insert(idx);
            }
        }
        if let Some(handles) = self.att_keys_by_conn.remove(&handle) {
            for att_h in handles {
                self.att_index.remove(&(handle, att_h));
            }
        }
        if let Some(dlcis) = self.rfcomm_keys_by_conn.remove(&handle) {
            for dlci in dlcis {
                let key = (handle, dlci);
                if let Some(idx) = self.rfcomm_index.remove(&key) {
                    self.sealed_rfcomm_rows.insert(idx);
                    let preview = self.rfcomm_previews.remove(&key).unwrap_or_default();
                    if let Some(ch) = self.report.rfcomm_channels.get_mut(idx) {
                        if ch.peer_addr.is_none() {
                            ch.peer_addr = old_addr.clone();
                        }
                        let n = preview.len().min(64);
                        ch.sample_hex = hex::encode(&preview[..n]);
                        ch.ascii_preview = ascii_preview(&preview);
                    }
                }
            }
        }
        if let Some(rows) = self.rfcomm_rows_by_conn.remove(&handle) {
            for idx in rows {
                if let Some(ch) = self.report.rfcomm_channels.get_mut(idx)
                    && ch.peer_addr.is_none()
                {
                    ch.peer_addr = old_addr.clone();
                }
                self.sealed_rfcomm_rows.insert(idx);
            }
        }

        self.l2cap_reasm.remove(&(handle, false));
        self.l2cap_reasm.remove(&(handle, true));
        if let Some(cids) = self.l2cap_cids_by_conn.remove(&handle) {
            for cid in cids {
                self.l2cap_psm.remove(&(handle, cid));
            }
        }
        self.last_pending_psm.remove(&handle);
        self.rfcomm_streams.remove(&(handle, false));
        self.rfcomm_streams.remove(&(handle, true));
        self.rfcomm_has_fcs.remove(&(handle, false));
        self.rfcomm_has_fcs.remove(&(handle, true));
        self.att_pending_read.remove(&handle);
        self.att_pending_type.remove(&handle);
        if let Some(hids) = self.att_hid_by_conn.remove(&handle) {
            for h in hids {
                self.att_hid_handles.remove(&(handle, h));
            }
        }
        if let Some(keys) = self.obex_keys_by_conn.remove(&handle) {
            for key in keys {
                self.drop_obex_key(key);
            }
        }
    }

    fn ensure_device(&mut self, addr: &str, is_ble: bool, pkt: u32) -> Option<usize> {
        if let Some(&idx) = self.devices.get(addr) {
            if is_ble && let Some(d) = self.report.devices.get_mut(idx) {
                d.is_ble = true;
            }
            return Some(idx);
        }
        if self.report.devices.len() >= MAX_BT_DEVICES {
            self.report.devices_truncated = true;
            return None;
        }
        let idx = self.report.devices.len();
        self.report.devices.push(BtDevice {
            address: addr.to_string(),
            name: None,
            addr_type: None,
            rssi_min: None,
            rssi_max: None,
            rssi_last: None,
            service_uuids: Vec::new(),
            manufacturer_ids: Vec::new(),
            adv_count: 0,
            is_ble,
            first_packet: pkt,
            last_packet: pkt,
        });
        self.devices.insert(addr.to_string(), idx);
        Some(idx)
    }

    fn process_adv_report(
        &mut self,
        pkt: u32,
        address: String,
        event_type: u8,
        addr_type: u8,
        data: &[u8],
        rssi: i8,
    ) {
        let adv = parse_ad_structures(data);
        let mut list_truncated = false;
        if let Some(idx) = self.ensure_device(&address, true, pkt)
            && let Some(d) = self.report.devices.get_mut(idx)
        {
            d.addr_type = Some(addr_type_label(addr_type));
            if let Some(name) = &adv.local_name {
                d.name = Some(name.clone());
            }
            const MAX_DEVICE_LIST_ITEMS: usize = 256;
            for u in &adv.service_uuids {
                if d.service_uuids.len() >= MAX_DEVICE_LIST_ITEMS {
                    list_truncated = true;
                    break;
                }
                if !d.service_uuids.contains(u) {
                    d.service_uuids.push(u.clone());
                }
            }
            for m in &adv.manufacturer_ids {
                if d.manufacturer_ids.len() >= MAX_DEVICE_LIST_ITEMS {
                    list_truncated = true;
                    break;
                }
                if !d.manufacturer_ids.contains(m) {
                    d.manufacturer_ids.push(m.clone());
                }
            }
            d.rssi_min = Some(d.rssi_min.map_or(rssi, |v| v.min(rssi)));
            d.rssi_max = Some(d.rssi_max.map_or(rssi, |v| v.max(rssi)));
            d.rssi_last = Some(rssi);
            d.adv_count = d.adv_count.saturating_add(1);
            d.first_packet = d.first_packet.min(pkt);
            d.last_packet = d.last_packet.max(pkt);
        }
        if list_truncated {
            self.report.adv_truncated = true;
        }
        if self.report.adv_reports.len() < MAX_BT_ADV_REPORTS {
            self.report.adv_reports.push(BtAdvReport {
                packet_number: pkt,
                address,
                event_type,
                rssi: Some(rssi),
                local_name: adv.local_name,
                service_uuids: adv.service_uuids,
                manufacturer_hex: adv.manufacturer_hex,
            });
        } else {
            self.report.adv_truncated = true;
        }
    }

    fn handle_event(&mut self, body: &[u8], pkt: u32) {
        if body.len() < 2 {
            return;
        }
        let event = body[0];
        let plen = body[1] as usize;
        let end = 2usize.saturating_add(plen).min(body.len());
        let params = &body[2..end];
        match event {
            0x03 => {
                if params.len() >= 11 {
                    let status = params[0];
                    let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0fff;
                    let addr = format_addr(&params[3..9]);
                    if status == 0 {
                        self.clear_conn_state(handle);
                        self.conn_addr.insert(handle, addr.clone());
                        if let Some(idx) = self.ensure_device(&addr, false, pkt)
                            && let Some(d) = self.report.devices.get_mut(idx)
                        {
                            d.first_packet = d.first_packet.min(pkt);
                            d.last_packet = d.last_packet.max(pkt);
                        }
                    }
                }
            }
            0x05 => {
                if params.len() >= 3 && params[0] == 0 {
                    let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0fff;
                    self.clear_conn_state(handle);
                }
            }
            0x3e => {
                let Some(&sub) = params.first() else {
                    return;
                };
                let sp = &params[1..];
                match sub {
                    0x01 | 0x0a => {
                        if sp.len() >= 11 {
                            let status = sp[0];
                            let handle = u16::from_le_bytes([sp[1], sp[2]]) & 0x0fff;
                            let addr_type = sp[4];
                            let addr = format_addr(&sp[5..11]);
                            if status == 0 {
                                self.clear_conn_state(handle);
                                self.conn_addr.insert(handle, addr.clone());
                                if let Some(idx) = self.ensure_device(&addr, true, pkt)
                                    && let Some(d) = self.report.devices.get_mut(idx)
                                {
                                    d.addr_type = Some(addr_type_label(addr_type));
                                    d.first_packet = d.first_packet.min(pkt);
                                    d.last_packet = d.last_packet.max(pkt);
                                }
                            }
                        }
                    }
                    0x02 => {
                        if sp.is_empty() {
                            return;
                        }
                        let num = sp[0] as usize;
                        let mut pos = 1usize;
                        for _ in 0..num {
                            if pos + 9 > sp.len() {
                                break;
                            }
                            let event_type = sp[pos];
                            let addr_type = sp[pos + 1];
                            let addr = format_addr(&sp[pos + 2..pos + 8]);
                            let data_len = sp[pos + 8] as usize;
                            pos += 9;
                            if pos + data_len + 1 > sp.len() {
                                break;
                            }
                            let data = &sp[pos..pos + data_len];
                            pos += data_len;
                            let rssi = sp[pos] as i8;
                            pos += 1;
                            self.process_adv_report(pkt, addr, event_type, addr_type, data, rssi);
                        }
                    }
                    0x0d => {
                        if sp.is_empty() {
                            return;
                        }
                        let num = sp[0] as usize;
                        let mut pos = 1usize;
                        for _ in 0..num {
                            if pos + 24 > sp.len() {
                                break;
                            }
                            let event_type = u16::from_le_bytes([sp[pos], sp[pos + 1]]) as u8;
                            let addr_type = sp[pos + 2];
                            let addr = format_addr(&sp[pos + 3..pos + 9]);
                            // Bluetooth Core Spec Vol 4 Part E §7.7.65.13: RSSI is at offset 13.
                            let rssi = sp[pos + 13] as i8;
                            let data_len = sp[pos + 23] as usize;
                            let ds = pos + 24;
                            if ds + data_len > sp.len() {
                                break;
                            }
                            let data = &sp[ds..ds + data_len];
                            self.process_adv_report(pkt, addr, event_type, addr_type, data, rssi);
                            pos = ds + data_len;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn handle_acl(&mut self, body: &[u8], pkt: u32, is_rx: bool) {
        if body.len() < 4 {
            return;
        }
        let hdr = u16::from_le_bytes([body[0], body[1]]);
        let conn_handle = hdr & 0x0fff;
        let pb = (hdr >> 12) & 0x03;
        let dlen = u16::from_le_bytes([body[2], body[3]]) as usize;
        let end = 4usize.saturating_add(dlen).min(body.len());
        if end <= 4 {
            return;
        }
        let data = &body[4..end];
        let key = (conn_handle, is_rx);
        match pb {
            0x00 | 0x02 => {
                self.l2cap_reasm.remove(&key);
                if data.len() < 4 {
                    return;
                }
                let l2cap_len = u16::from_le_bytes([data[0], data[1]]) as usize;
                let cid = u16::from_le_bytes([data[2], data[3]]);
                let total = l2cap_len.saturating_add(4);
                if total > MAX_BT_L2CAP_REASM_BYTES {
                    self.l2cap_reasm.remove(&key);
                    return;
                }
                if data.len() >= total {
                    self.handle_l2cap(cid, &data[4..total], conn_handle, is_rx, pkt);
                } else if self.l2cap_reasm.len() < 64 || self.l2cap_reasm.contains_key(&key) {
                    // Lazy growth: do not pre-allocate `total` bytes from an untrusted header.
                    let mut buf = Vec::with_capacity(data.len());
                    buf.extend_from_slice(data);
                    self.l2cap_reasm.insert(
                        key,
                        L2capReasm {
                            buf,
                            expected: total,
                            cid,
                        },
                    );
                }
            }
            0x01 => {
                let Some(mut r) = self.l2cap_reasm.remove(&key) else {
                    return;
                };
                let need = r.expected.saturating_sub(r.buf.len());
                let take = data.len().min(need);
                r.buf.extend_from_slice(&data[..take]);
                if r.buf.len() >= r.expected {
                    let payload = r.buf[4..r.expected].to_vec();
                    let cid = r.cid;
                    self.handle_l2cap(cid, &payload, conn_handle, is_rx, pkt);
                } else {
                    self.l2cap_reasm.insert(key, r);
                }
            }
            0x03 => {
                self.l2cap_reasm.remove(&key);
                if data.len() < 4 {
                    return;
                }
                let l2cap_len = u16::from_le_bytes([data[0], data[1]]) as usize;
                let cid = u16::from_le_bytes([data[2], data[3]]);
                let total = l2cap_len.saturating_add(4);
                if total > MAX_BT_L2CAP_REASM_BYTES || data.len() < total {
                    self.l2cap_reasm.remove(&key);
                    return;
                }
                self.handle_l2cap(cid, &data[4..total], conn_handle, is_rx, pkt);
            }
            _ => {}
        }
    }

    fn handle_l2cap(&mut self, cid: u16, payload: &[u8], conn_handle: u16, is_rx: bool, pkt: u32) {
        self.report.l2cap_packets = self.report.l2cap_packets.saturating_add(1);
        match cid {
            0x0001 => self.handle_signaling(payload, conn_handle, true),
            0x0005 => self.handle_signaling(payload, conn_handle, false),
            0x0004 => self.handle_att(payload, conn_handle, is_rx, pkt),
            _ => {
                let psm = self.l2cap_psm.get(&(conn_handle, cid)).copied();
                match psm {
                    Some(0x0003) => self.handle_rfcomm(payload, conn_handle, is_rx, pkt),
                    Some(p) if p == 0x0011 || p == 0x0013 => {
                        self.handle_hid(p, payload, conn_handle, pkt);
                    }
                    Some(_) => {
                        if looks_like_obex(payload) {
                            self.feed_obex(
                                ObexKey::L2cap(conn_handle, cid),
                                payload,
                                is_rx,
                                conn_handle,
                                None,
                                "l2cap",
                                pkt,
                            );
                        }
                    }
                    None => {
                        if looks_like_rfcomm(payload) {
                            self.track_l2cap_cid(conn_handle, cid, 0x0003);
                            self.handle_rfcomm(payload, conn_handle, is_rx, pkt);
                        } else if looks_like_obex(payload) {
                            self.feed_obex(
                                ObexKey::L2cap(conn_handle, cid),
                                payload,
                                is_rx,
                                conn_handle,
                                None,
                                "l2cap",
                                pkt,
                            );
                        }
                    }
                }
            }
        }
    }

    fn handle_signaling(&mut self, pdu: &[u8], conn_handle: u16, classic: bool) {
        let mut pos = 0usize;
        let mut guard = 0usize;
        while pos + 4 <= pdu.len() && guard < 64 {
            guard += 1;
            let code = pdu[pos];
            let len = u16::from_le_bytes([pdu[pos + 2], pdu[pos + 3]]) as usize;
            let start = pos + 4;
            let Some(end) = start.checked_add(len) else {
                break;
            };
            if end > pdu.len() {
                break;
            }
            let data = &pdu[start..end];
            if classic && code == 0x02 && data.len() >= 4 {
                let psm = u16::from_le_bytes([data[0], data[1]]);
                let scid = u16::from_le_bytes([data[2], data[3]]);
                self.track_l2cap_cid(conn_handle, scid, psm);
                self.last_pending_psm.insert(conn_handle, psm);
            } else if classic && code == 0x03 && data.len() >= 6 {
                let dcid = u16::from_le_bytes([data[0], data[1]]);
                let scid = u16::from_le_bytes([data[2], data[3]]);
                let result = u16::from_le_bytes([data[4], data[5]]);
                if result == 0 {
                    let psm = self
                        .l2cap_psm
                        .get(&(conn_handle, scid))
                        .copied()
                        .or_else(|| self.last_pending_psm.get(&conn_handle).copied());
                    if let Some(psm) = psm {
                        self.track_l2cap_cid(conn_handle, dcid, psm);
                    }
                }
            } else if matches!(code, 0x06 | 0x07) && data.len() >= 4 {
                // L2CAP Disconnection Request (0x06) / Response (0x07): [DCID(2), SCID(2)].
                let dcid = u16::from_le_bytes([data[0], data[1]]);
                let scid = u16::from_le_bytes([data[2], data[3]]);
                for cid in [dcid, scid] {
                    self.remove_l2cap_cid(conn_handle, cid);
                }
            } else if !classic && code == 0x14 && data.len() >= 4 {
                let psm = u16::from_le_bytes([data[0], data[1]]);
                let scid = u16::from_le_bytes([data[2], data[3]]);
                self.track_l2cap_cid(conn_handle, scid, psm);
                self.last_pending_psm.insert(conn_handle, psm);
            } else if !classic && code == 0x15 && data.len() >= 10 {
                let dcid = u16::from_le_bytes([data[0], data[1]]);
                let result = u16::from_le_bytes([data[8], data[9]]);
                if result == 0
                    && let Some(psm) = self.last_pending_psm.get(&conn_handle).copied()
                {
                    self.track_l2cap_cid(conn_handle, dcid, psm);
                }
            } else if !classic && code == 0x17 && data.len() >= 10 {
                // Core Spec Vol 3 Part A §4.25: SPSM(2), MTU(2), MPS(2), Credits(2), SCID[](2*N)
                let psm = u16::from_le_bytes([data[0], data[1]]);
                let mut scid_pos = 8usize;
                while scid_pos + 2 <= data.len() && self.l2cap_psm.len() < 1024 {
                    let scid = u16::from_le_bytes([data[scid_pos], data[scid_pos + 1]]);
                    self.track_l2cap_cid(conn_handle, scid, psm);
                    scid_pos += 2;
                }
                self.last_pending_psm.insert(conn_handle, psm);
            } else if !classic && code == 0x18 && data.len() >= 10 {
                // Core Spec Vol 3 Part A §4.26: MTU(2), MPS(2), Credits(2), Result(2), DCID[](2*N)
                let result = u16::from_le_bytes([data[6], data[7]]);
                if result == 0
                    && let Some(psm) = self.last_pending_psm.get(&conn_handle).copied()
                {
                    let mut dcid_pos = 8usize;
                    while dcid_pos + 2 <= data.len() && self.l2cap_psm.len() < 1024 {
                        let dcid = u16::from_le_bytes([data[dcid_pos], data[dcid_pos + 1]]);
                        self.track_l2cap_cid(conn_handle, dcid, psm);
                        dcid_pos += 2;
                    }
                }
            }
            pos = end;
        }
    }

    fn handle_rfcomm(&mut self, payload: &[u8], conn_handle: u16, is_rx: bool, pkt: u32) {
        let key = (conn_handle, is_rx);
        if payload.len() > MAX_BT_RFCOMM_STREAM_BYTES.saturating_mul(2) {
            self.report.rfcomm_truncated = true;
            return;
        }
        let known_fcs = self.rfcomm_has_fcs.get(&key).copied();
        let mut learned_fcs = known_fcs;
        let mut disconnected_dlcis: Vec<u8> = Vec::new();
        let (frames, total_frames) = {
            if !self.rfcomm_streams.contains_key(&key) && self.rfcomm_streams.len() >= 64 {
                self.report.rfcomm_truncated = true;
                return;
            }
            let buf = self.rfcomm_streams.entry(key).or_default();
            if buf.len().saturating_add(payload.len())
                > MAX_BT_RFCOMM_STREAM_BYTES.saturating_mul(2)
            {
                buf.clear();
                self.report.rfcomm_truncated = true;
            }
            buf.extend_from_slice(payload);
            let mut parsed: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut frame_count = 0usize;
            let mut pos = 0usize;
            loop {
                let avail = &buf[pos..];
                if avail.len() < 2 {
                    break;
                }
                let addr = avail[0];
                if addr & 1 == 0 {
                    pos = 0;
                    buf.clear();
                    break;
                }
                let raw_ctrl = avail[1];
                let pf = raw_ctrl & 0x10 != 0;
                let ctrl = raw_ctrl & !0x10;
                if avail.len() < 3 {
                    break;
                }
                let l0 = avail[2];
                // TS 27.010 Length field: EA=1 ends a single octet (7-bit length),
                // EA=0 means a second octet follows (extended 2-octet length).
                let ea_one_octet = l0 & 1 != 0;
                let (plen, lbytes) = if ea_one_octet {
                    ((l0 >> 1) as usize, 1usize)
                } else {
                    if avail.len() < 4 {
                        break;
                    }
                    let l1 = avail[3];
                    (((l0 >> 1) as usize) | ((l1 as usize) << 7), 2usize)
                };
                if plen > MAX_BT_RFCOMM_STREAM_BYTES {
                    pos = 0;
                    buf.clear();
                    break;
                }
                let credit_bytes = usize::from(ctrl == 0xef && pf);
                let info_start = 2 + lbytes + credit_bytes;
                let Some(info_end) = info_start.checked_add(plen) else {
                    pos = 0;
                    buf.clear();
                    break;
                };
                if avail.len() < info_end {
                    break;
                }
                // TS 27.010 / RFCOMM deterministic FCS framing:
                // - Control frames (SABM/UA/DM/DISC/UI) always carry a 1-byte FCS over addr+ctrl+len.
                // - UIH frames (0xef) use stream-learned FCS presence once proven via CRC-8,
                //   otherwise only consume a trailing FCS byte when CRC-8 matches and it does
                //   not collide with a valid next-frame header (avoiding heuristic desync).
                let is_mandatory_fcs_frame = ctrl != 0xef;
                let frame_end = if is_mandatory_fcs_frame {
                    if avail.len() < info_end + 1 {
                        break;
                    }
                    if rfcomm_fcs_valid(avail, lbytes, ctrl, avail[info_end]) {
                        learned_fcs = Some(true);
                        info_end + 1
                    } else {
                        // Do not latch `false` permanently on a single corrupted control FCS.
                        info_end
                    }
                } else if known_fcs == Some(true)
                    && avail.len() > info_end
                    && rfcomm_fcs_valid(avail, lbytes, ctrl, avail[info_end])
                {
                    info_end + 1
                } else if avail.len() == info_end {
                    info_end
                } else if avail.len() == info_end + 1 {
                    if rfcomm_fcs_valid(avail, lbytes, ctrl, avail[info_end]) {
                        info_end + 1
                    } else {
                        // Retain single trailing byte in case it begins the next fragmented frame.
                        info_end
                    }
                } else {
                    let fcs_match = rfcomm_fcs_valid(avail, lbytes, ctrl, avail[info_end]);
                    let starts_next_at_info_end =
                        avail[info_end] & 1 == 1 && is_rfcomm_control(avail[info_end + 1]);
                    let starts_next_after_fcs = avail.len() >= info_end + 3
                        && avail[info_end + 1] & 1 == 1
                        && is_rfcomm_control(avail[info_end + 2]);
                    if fcs_match && (!starts_next_at_info_end || starts_next_after_fcs) {
                        info_end + 1
                    } else if starts_next_at_info_end {
                        info_end
                    } else if fcs_match {
                        info_end + 1
                    } else {
                        info_end
                    }
                };
                let info = &avail[info_start..info_end];
                let dlci = addr >> 2;
                frame_count += 1;
                if dlci > 0 && ctrl == 0x43 {
                    disconnected_dlcis.push(dlci);
                } else if dlci > 0 && (ctrl == 0xef || ctrl == 0x03) && !info.is_empty() {
                    parsed.push((dlci, info.to_vec()));
                }
                pos += frame_end;
            }
            if pos > 0 {
                buf.drain(..pos);
            }
            (parsed, frame_count)
        };
        if let Some(has_fcs) = learned_fcs {
            self.rfcomm_has_fcs.insert(key, has_fcs);
        }
        self.report.rfcomm_packets = self
            .report
            .rfcomm_packets
            .saturating_add(total_frames as u64);
        for dlci in disconnected_dlcis {
            self.drop_obex_key(ObexKey::Rfcomm(conn_handle, dlci));
            if let Some(set) = self.rfcomm_keys_by_conn.get_mut(&conn_handle) {
                set.remove(&dlci);
                if set.is_empty() {
                    self.rfcomm_keys_by_conn.remove(&conn_handle);
                }
            }
            if let Some(idx) = self.rfcomm_index.remove(&(conn_handle, dlci)) {
                if let Some(ch) = self.report.rfcomm_channels.get_mut(idx) {
                    if ch.peer_addr.is_none() {
                        ch.peer_addr = self.conn_addr.get(&conn_handle).cloned();
                    }
                    if let Some(preview) = self.rfcomm_previews.remove(&(conn_handle, dlci)) {
                        let n = preview.len().min(64);
                        ch.sample_hex = hex::encode(&preview[..n]);
                        ch.ascii_preview = ascii_preview(&preview);
                    }
                } else {
                    self.rfcomm_previews.remove(&(conn_handle, dlci));
                }
                self.sealed_rfcomm_rows.insert(idx);
            }
        }
        for (dlci, data) in frames {
            self.update_rfcomm_channel(conn_handle, dlci, &data, is_rx, pkt);
            self.feed_obex(
                ObexKey::Rfcomm(conn_handle, dlci),
                &data,
                is_rx,
                conn_handle,
                Some(dlci),
                "rfcomm",
                pkt,
            );
        }
    }

    fn update_rfcomm_channel(
        &mut self,
        conn_handle: u16,
        dlci: u8,
        data: &[u8],
        is_rx: bool,
        pkt: u32,
    ) {
        let key = (conn_handle, dlci);
        let idx = if let Some(&i) = self.rfcomm_index.get(&key) {
            i
        } else {
            if self.report.rfcomm_channels.len() >= MAX_BT_RFCOMM_CHANNELS {
                self.report.rfcomm_truncated = true;
                return;
            }
            let i = self.report.rfcomm_channels.len();
            self.report.rfcomm_channels.push(BtRfcommChannel {
                conn_handle,
                peer_addr: self.conn_addr.get(&conn_handle).cloned(),
                dlci,
                direction_tx_bytes: 0,
                direction_rx_bytes: 0,
                frame_count: 0,
                first_packet: pkt,
                last_packet: pkt,
                ascii_preview: String::new(),
                sample_hex: String::new(),
                truncated: false,
            });
            self.rfcomm_index.insert(key, i);
            self.rfcomm_previews.insert(key, Vec::new());
            self.rfcomm_keys_by_conn
                .entry(conn_handle)
                .or_default()
                .insert(dlci);
            self.rfcomm_rows_by_conn
                .entry(conn_handle)
                .or_default()
                .push(i);
            i
        };
        if let Some(ch) = self.report.rfcomm_channels.get_mut(idx) {
            if is_rx {
                ch.direction_rx_bytes = ch.direction_rx_bytes.saturating_add(data.len() as u64);
            } else {
                ch.direction_tx_bytes = ch.direction_tx_bytes.saturating_add(data.len() as u64);
            }
            ch.frame_count = ch.frame_count.saturating_add(1);
            ch.first_packet = ch.first_packet.min(pkt);
            ch.last_packet = ch.last_packet.max(pkt);
            if ch.peer_addr.is_none() {
                ch.peer_addr = self.conn_addr.get(&conn_handle).cloned();
            }
        }
        if let Some(preview) = self.rfcomm_previews.get_mut(&key) {
            let mut overflowed = false;
            if preview.len() < 256 {
                let take = (256 - preview.len()).min(data.len());
                preview.extend_from_slice(&data[..take]);
                if take < data.len() {
                    overflowed = true;
                }
            } else if !data.is_empty() {
                overflowed = true;
            }
            if overflowed {
                if let Some(ch) = self.report.rfcomm_channels.get_mut(idx) {
                    ch.truncated = true;
                }
                self.report.rfcomm_truncated = true;
            }
        } else {
            let take = data.len().min(256);
            if take < data.len() {
                if let Some(ch) = self.report.rfcomm_channels.get_mut(idx) {
                    ch.truncated = true;
                }
                self.report.rfcomm_truncated = true;
            }
            self.rfcomm_previews.insert(key, data[..take].to_vec());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn feed_obex(
        &mut self,
        key: ObexKey,
        data: &[u8],
        is_rx: bool,
        _conn_handle: u16,
        _dlci: Option<u8>,
        source_proto: &'static str,
        pkt: u32,
    ) {
        if data.is_empty() {
            return;
        }
        if !self.obex_streams.contains_key(&key) {
            if !looks_like_obex(data) {
                return;
            }
            if self.obex_streams.len() >= 256 {
                self.report.obex_truncated = true;
                return;
            }
            self.obex_streams.insert(key, ObexState::new(source_proto));
            self.obex_keys_by_conn
                .entry(key.conn_handle())
                .or_default()
                .insert(key);
        }
        let mut completed: Vec<Vec<u8>> = Vec::new();
        let mut buffer_truncated = false;
        let mut buf_delta_add = 0usize;
        let mut buf_delta_sub = 0usize;
        if let Some(st) = self.obex_streams.get_mut(&key) {
            let dir = st.dir_mut(is_rx);
            let buf = &mut dir.buf;
            let before = buf.len();
            let avail_global_buf =
                MAX_BT_OBEX_STREAM_BUFFER_GLOBAL_BYTES.saturating_sub(self.obex_stream_buf_bytes);
            if data.len() > MAX_BT_OBEX_STREAM_BUFFER_BYTES
                || buf.len().saturating_add(data.len()) > MAX_BT_OBEX_STREAM_BUFFER_BYTES
            {
                buf.clear();
                buffer_truncated = true;
            }
            let avail_after_clear =
                avail_global_buf.saturating_add(before.saturating_sub(buf.len()));
            let take = data
                .len()
                .min(MAX_BT_OBEX_STREAM_BUFFER_BYTES)
                .min(avail_after_clear);
            if take < data.len() {
                buffer_truncated = true;
            }
            if take > 0 {
                buf.extend_from_slice(&data[..take]);
            }
            if buffer_truncated {
                dir.truncated = true;
            }
            let mut guard = 0usize;
            let mut pos = 0usize;
            while guard < 64 && buf.len().saturating_sub(pos) >= 3 {
                guard += 1;
                let total = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
                if total < 3 {
                    pos += 1;
                    continue;
                }
                if buf.len().saturating_sub(pos) < total {
                    break;
                }
                completed.push(buf[pos..pos + total].to_vec());
                pos += total;
            }
            if pos > 0 {
                buf.drain(..pos);
            }
            let after = buf.len();
            if after >= before {
                buf_delta_add = after - before;
            } else {
                buf_delta_sub = before - after;
            }
        }
        self.obex_stream_buf_bytes = self
            .obex_stream_buf_bytes
            .saturating_add(buf_delta_add)
            .saturating_sub(buf_delta_sub);
        if buffer_truncated {
            self.report.obex_truncated = true;
        }
        for packet in completed {
            self.process_obex_packet(key, is_rx, &packet, pkt);
        }
    }

    fn process_obex_packet(&mut self, key: ObexKey, is_rx: bool, packet: &[u8], pkt: u32) {
        if packet.len() < 3 {
            return;
        }
        self.report.obex_packets = self.report.obex_packets.saturating_add(1);
        let opcode = packet[0];
        if matches!(opcode, 0x80 | 0x81 | 0xff) {
            let mut freed = 0usize;
            if let Some(st) = self.obex_streams.get_mut(&key) {
                freed = st.dir_mut(is_rx).clear_semantic();
            }
            self.obex_global_bytes = self.obex_global_bytes.saturating_sub(freed);
        }
        let is_put = opcode == 0x02 || opcode == 0x82;
        let mut new_name: Option<String> = None;
        let mut new_mime: Option<String> = None;
        let mut exceeded = false;
        let mut exceeded_global = false;
        let mut end_of_body = false;
        let mut used = self
            .obex_streams
            .get(&key)
            .map_or(0, |st| st.dir_ref(is_rx).body.len());
        let global_available = self.obex_budget.saturating_sub(self.obex_global_bytes);
        let mut global_taken = 0usize;
        let Some(st) = self.obex_streams.get_mut(&key) else {
            return;
        };
        let dir = st.dir_mut(is_rx);
        let mut pos = 3usize;
        let mut guard = 0usize;
        while pos < packet.len() && guard < 256 {
            guard += 1;
            let hi = packet[pos];
            match hi & 0xc0 {
                0x00 => {
                    if pos + 3 > packet.len() {
                        break;
                    }
                    let hlen = u16::from_be_bytes([packet[pos + 1], packet[pos + 2]]) as usize;
                    if hlen < 3 || pos + hlen > packet.len() {
                        break;
                    }
                    let val = &packet[pos + 3..pos + hlen];
                    if hi == 0x01 {
                        let name = decode_utf16be(val);
                        if !name.is_empty() {
                            new_name = Some(name);
                        }
                    }
                    pos += hlen;
                }
                0x40 => {
                    if pos + 3 > packet.len() {
                        break;
                    }
                    let hlen = u16::from_be_bytes([packet[pos + 1], packet[pos + 2]]) as usize;
                    if hlen < 3 || pos + hlen > packet.len() {
                        break;
                    }
                    let val = &packet[pos + 3..pos + hlen];
                    if hi == 0x42 {
                        let mime = String::from_utf8_lossy(val);
                        new_mime = Some(mime.trim_matches('\0').trim().to_string());
                    } else if is_put && (hi == 0x48 || hi == 0x49) {
                        if used < MAX_BT_OBEX_FILE_BYTES {
                            let file_room = MAX_BT_OBEX_FILE_BYTES - used;
                            let global_room = global_available.saturating_sub(global_taken);
                            let per_scope = val.len().min(file_room);
                            let take = per_scope.min(global_room);
                            if take > 0 {
                                dir.body.extend_from_slice(&val[..take]);
                                used += take;
                                global_taken += take;
                            }
                            if take < val.len() {
                                exceeded = true;
                                if take < per_scope {
                                    exceeded_global = true;
                                }
                            }
                        } else if !val.is_empty() {
                            exceeded = true;
                        }
                        if hi == 0x49 {
                            end_of_body = true;
                        }
                    }
                    pos += hlen;
                }
                0x80 => {
                    if pos + 2 > packet.len() {
                        break;
                    }
                    pos += 2;
                }
                _ => {
                    if pos + 5 > packet.len() {
                        break;
                    }
                    pos += 5;
                }
            }
        }
        if let Some(name) = new_name {
            dir.filename = Some(name);
        }
        if let Some(mime) = new_mime {
            dir.declared_mime = mime;
        }
        if is_put && (exceeded || exceeded_global) {
            dir.truncated = true;
        }
        self.obex_global_bytes = self.obex_global_bytes.saturating_add(global_taken);
        if exceeded || exceeded_global {
            self.report.obex_truncated = true;
        }
        if (is_put && opcode == 0x82) || end_of_body {
            self.finish_obex(key, is_rx, pkt);
        }
    }

    fn finish_obex(&mut self, key: ObexKey, is_rx: bool, pkt: u32) {
        let Some(st) = self.obex_streams.get_mut(&key) else {
            return;
        };
        let (conn_handle, dlci, source) = match key {
            ObexKey::Rfcomm(conn, dlci) => (conn, Some(dlci), st.source_proto),
            ObexKey::L2cap(conn, _) => (conn, None, st.source_proto),
        };
        let dir = st.dir_mut(is_rx);
        let body = std::mem::take(&mut dir.body);
        let filename = dir.filename.take();
        let mime = std::mem::take(&mut dir.declared_mime);
        let truncated = std::mem::replace(&mut dir.truncated, false);
        if body.is_empty() {
            return;
        }
        if self.report.obex_files.len() >= MAX_BT_OBEX_FILES {
            self.obex_global_bytes = self.obex_global_bytes.saturating_sub(body.len());
            self.report.obex_truncated = true;
            return;
        }
        let id = self.report.obex_files.len();
        let fname = filename
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("obex_file_{id}.bin"));
        let artifact = build_obex_artifact(id, NO_STREAM, fname, mime, body, truncated);
        self.report.obex_files.push(BtObexFile {
            artifact,
            source_proto: source.to_string(),
            conn_handle,
            dlci,
            packet_number: pkt,
        });
    }

    fn ensure_att(&mut self, conn: u16, handle: u16, pkt: u32) -> Option<usize> {
        if let Some(&idx) = self.att_index.get(&(conn, handle)) {
            return Some(idx);
        }
        if self.report.att_handles.len() >= MAX_BT_ATT_HANDLES {
            self.report.att_truncated = true;
            return None;
        }
        let idx = self.report.att_handles.len();
        self.report.att_handles.push(BtAttHandleSummary {
            conn_handle: conn,
            peer_addr: self.conn_addr.get(&conn).cloned(),
            att_handle: handle,
            first_packet: pkt,
            last_packet: pkt,
            ..Default::default()
        });
        self.att_index.insert((conn, handle), idx);
        self.att_keys_by_conn.entry(conn).or_default().push(handle);
        self.att_rows_by_conn.entry(conn).or_default().push(idx);
        Some(idx)
    }

    fn att_append(&mut self, conn: u16, handle: u16, data: &[u8], counter: u8, pkt: u32) {
        let Some(idx) = self.ensure_att(conn, handle, pkt) else {
            return;
        };
        let Some(h) = self.report.att_handles.get_mut(idx) else {
            return;
        };
        match counter {
            0 => h.read_count = h.read_count.saturating_add(1),
            1 => h.write_count = h.write_count.saturating_add(1),
            2 => h.notify_count = h.notify_count.saturating_add(1),
            _ => h.indicate_count = h.indicate_count.saturating_add(1),
        }
        h.total_bytes = h.total_bytes.saturating_add(data.len() as u64);
        if h.concat_bytes.len() < MAX_BT_ATT_STREAM_BYTES {
            let room = MAX_BT_ATT_STREAM_BYTES - h.concat_bytes.len();
            let take = data.len().min(room);
            h.concat_bytes.extend_from_slice(&data[..take]);
            if take < data.len() {
                h.concat_truncated = true;
            }
        } else if !data.is_empty() {
            h.concat_truncated = true;
        }
        h.first_packet = h.first_packet.min(pkt);
        h.last_packet = h.last_packet.max(pkt);
        if h.peer_addr.is_none() {
            h.peer_addr = self.conn_addr.get(&conn).cloned();
        }
    }

    fn push_hid_report(&mut self, pkt: u32, conn_handle: u16, source: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.report.hid_packets = self.report.hid_packets.saturating_add(1);
        if self.report.hid_reports.len() >= MAX_BT_HID_REPORTS {
            self.report.hid_truncated = true;
            return;
        }
        const MAX_HID_HEX_SRC_BYTES: usize = 256;
        let preview_len = data.len().min(MAX_HID_HEX_SRC_BYTES);
        self.report.hid_reports.push(BtHidReport {
            packet_number: pkt,
            conn_handle,
            source: source.to_string(),
            data_hex: hex::encode(&data[..preview_len]),
            len: data.len(),
        });
    }

    fn handle_att(&mut self, payload: &[u8], conn: u16, _is_rx: bool, pkt: u32) {
        self.report.att_packets = self.report.att_packets.saturating_add(1);
        let Some(&op) = payload.first() else {
            return;
        };
        match op {
            0x0a | 0x0c => {
                if payload.len() >= 3 {
                    let handle = u16::from_le_bytes([payload[1], payload[2]]);
                    self.att_pending_read.insert(conn, handle);
                    let _ = self.ensure_att(conn, handle, pkt);
                }
            }
            0x0b | 0x0d => {
                if !payload.is_empty()
                    && let Some(handle) = self.att_pending_read.get(&conn).copied()
                {
                    self.att_append(conn, handle, &payload[1..], 0, pkt);
                }
            }
            0x12 | 0x52 => {
                if payload.len() >= 3 {
                    let handle = u16::from_le_bytes([payload[1], payload[2]]);
                    self.att_append(conn, handle, &payload[3..], 1, pkt);
                }
            }
            0x16 => {
                if payload.len() >= 5 {
                    let handle = u16::from_le_bytes([payload[1], payload[2]]);
                    self.att_append(conn, handle, &payload[5..], 1, pkt);
                }
            }
            0x1b | 0x1d => {
                if payload.len() >= 3 {
                    let handle = u16::from_le_bytes([payload[1], payload[2]]);
                    let val = &payload[3..];
                    let counter = if op == 0x1b { 2 } else { 3 };
                    self.att_append(conn, handle, val, counter, pkt);
                    if self.att_hid_handles.contains(&(conn, handle)) {
                        self.push_hid_report(pkt, conn, "ble_att", val);
                    }
                }
            }
            0x08 => {
                if payload.len() >= 7 {
                    let uuid = &payload[5..];
                    let kind = if is_char_decl_uuid(uuid) {
                        1u8
                    } else if is_hid_report_uuid(uuid) {
                        2u8
                    } else {
                        0u8
                    };
                    self.att_pending_type.insert(conn, kind);
                }
            }
            0x09 => {
                if payload.len() >= 2 {
                    let entry_len = payload[1] as usize;
                    if entry_len >= 2 {
                        let req_kind = self.att_pending_type.remove(&conn).unwrap_or(0);
                        let mut pos = 2usize;
                        while pos + entry_len <= payload.len() {
                            let handle = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                            let value = &payload[pos + 2..pos + entry_len];
                            if req_kind == 1 && value.len() >= 5 {
                                // Characteristic declaration (0x2803): [props(1), value_handle(2), uuid(2|16)]
                                let value_handle = u16::from_le_bytes([value[1], value[2]]);
                                let char_uuid = &value[3..];
                                if is_hid_report_uuid(char_uuid) {
                                    self.track_hid_handle(conn, value_handle);
                                }
                                self.att_append(conn, handle, value, 0, pkt);
                            } else if req_kind == 2 {
                                // Direct Read By Type for 0x2A4D returns the report attribute itself.
                                self.track_hid_handle(conn, handle);
                                self.att_append(conn, handle, value, 0, pkt);
                            } else {
                                self.att_append(conn, handle, value, 0, pkt);
                            }
                            pos += entry_len;
                        }
                    }
                }
            }
            0x04 => {
                if payload.len() >= 5 {
                    let start = u16::from_le_bytes([payload[1], payload[2]]);
                    self.att_pending_read.insert(conn, start);
                }
            }
            0x05 if payload.len() >= 2 => {
                let fmt = payload[1];
                let (step, uuid_len) = match fmt {
                    1 => (4usize, 2usize),
                    2 => (18usize, 16usize),
                    _ => (0, 0),
                };
                if step > 0 {
                    let mut pos = 2usize;
                    while pos + step <= payload.len() {
                        let handle = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                        let uuid = &payload[pos + 2..pos + 2 + uuid_len];
                        if is_hid_report_uuid(uuid) {
                            self.track_hid_handle(conn, handle);
                        }
                        self.att_append(conn, handle, uuid, 0, pkt);
                        pos += step;
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_hid(&mut self, psm: u16, payload: &[u8], conn: u16, pkt: u32) {
        if psm != 0x0013 || payload.is_empty() {
            return;
        }
        let report = match payload[0] {
            0xa1..=0xa3 => &payload[1..],
            _ => payload,
        };
        self.push_hid_report(pkt, conn, "classic_hid", report);
    }

    fn process_packet(&mut self, file: &mut std::fs::File, scratch: &mut Vec<u8>, idx: usize) {
        let Some(rec) = self.index.packets.get(idx) else {
            return;
        };
        let link_type = rec.link_type;
        let file_offset = rec.file_offset;
        if !linktype::is_bluetooth(link_type) {
            return;
        }
        if link_type == linktype::BLUETOOTH_LE_LL {
            self.report.total_bt_packets = self.report.total_bt_packets.saturating_add(1);
            if !self.note_251 {
                self.note_251 = true;
                self.report
                    .notes
                    .push("包含 link_type 251 (BLE LL) 数据，仅累计包数未深度解析".to_string());
            }
            return;
        }
        if let Err(err) = self.index.read_packet_bytes_into(file, idx, scratch) {
            self.report.read_errors = self.report.read_errors.saturating_add(1);
            if self.report.io_error.is_none() {
                self.report.io_error = Some(err.to_string());
            }
            return;
        }
        let bytes: &[u8] = scratch.as_slice();
        let pkt = (idx as u32).saturating_add(1);
        self.report.total_bt_packets = self.report.total_bt_packets.saturating_add(1);
        let (ptype, body, is_rx) = match link_type {
            linktype::BLUETOOTH_HCI_H4_WITH_PHDR => {
                if bytes.len() < 5 {
                    return;
                }
                let dir = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                (bytes[4], &bytes[5..], dir & 1 != 0)
            }
            linktype::BLUETOOTH_LINUX_MONITOR if self.btsnoop_datalink == Some(2001) => {
                // BlueZ btmon btsnoop (datalink 2001) stores opcode in record flags (low 16 bits)
                // and raw HCI bytes in the record payload with no 4-byte pseudo-header.
                let flags = match self.index.btsnoop_flags.get(idx).copied() {
                    Some(fl) => fl,
                    None => match read_btsnoop_record_flags_from(&mut *file, file_offset) {
                        Some((fl, _)) => fl,
                        None => {
                            self.report.read_errors = self.report.read_errors.saturating_add(1);
                            if self.report.io_error.is_none() {
                                self.report.io_error =
                                    Some("btsnoop 记录 flags 读取失败".to_string());
                            }
                            return;
                        }
                    },
                };
                let opcode = (flags & 0xffff) as u16;
                let (ptype, rx) = match opcode {
                    0x0002 => (0x01u8, false),
                    0x0003 => (0x04u8, true),
                    0x0004 => (0x02u8, false),
                    0x0005 => (0x02u8, true),
                    0x0006 => (0x03u8, false),
                    0x0007 => (0x03u8, true),
                    _ => return,
                };
                (ptype, bytes, rx)
            }
            linktype::BLUETOOTH_LINUX_MONITOR => {
                if bytes.len() < 4 {
                    return;
                }
                let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
                let (ptype, rx) = match opcode {
                    0x0002 => (0x01u8, false),
                    0x0003 => (0x04u8, true),
                    0x0004 => (0x02u8, false),
                    0x0005 => (0x02u8, true),
                    0x0006 => (0x03u8, false),
                    0x0007 => (0x03u8, true),
                    _ => return,
                };
                (ptype, &bytes[4..], rx)
            }
            linktype::BLUETOOTH_HCI_H4 if self.btsnoop_datalink == Some(1001) => {
                let flags_pair = self
                    .index
                    .btsnoop_flags
                    .get(idx)
                    .copied()
                    .map(|fl| (fl, fl & 0x01 != 0))
                    .or_else(|| read_btsnoop_record_flags_from(&mut *file, file_offset));
                let Some((flags, rx)) = flags_pair else {
                    self.report.read_errors = self.report.read_errors.saturating_add(1);
                    if self.report.io_error.is_none() {
                        self.report.io_error = Some("btsnoop 记录 flags 读取失败".to_string());
                    }
                    return;
                };
                let cmd_or_event = flags & 0x02 != 0;
                let ptype = if cmd_or_event {
                    if rx { 0x04u8 } else { 0x01u8 }
                } else {
                    0x02u8
                };
                (ptype, bytes, rx)
            }
            _ => {
                let Some(&ptype) = bytes.first() else {
                    return;
                };
                (ptype, &bytes[1..], self.index.packet_is_b2a_fast(idx))
            }
        };
        match ptype {
            0x01 => {
                self.report.hci_cmd_packets = self.report.hci_cmd_packets.saturating_add(1);
            }
            0x04 => {
                self.report.hci_event_packets = self.report.hci_event_packets.saturating_add(1);
                self.handle_event(body, pkt);
            }
            0x02 => {
                self.report.hci_acl_packets = self.report.hci_acl_packets.saturating_add(1);
                self.handle_acl(body, pkt, is_rx);
            }
            0x03 => {
                self.report.hci_sco_packets = self.report.hci_sco_packets.saturating_add(1);
            }
            _ => {}
        }
    }

    fn finalize(mut self) -> BtReport {
        if self.cancelled() {
            self.report.cancelled = true;
            return self.report;
        }
        // Fill peer addresses that arrived after the first payload observation.
        for (idx, h) in self.report.att_handles.iter_mut().enumerate() {
            if h.peer_addr.is_none() && !self.sealed_att_rows.contains(&idx) {
                h.peer_addr = self.conn_addr.get(&h.conn_handle).cloned();
            }
            let n = h.concat_bytes.len().min(64);
            h.sample_hex = hex::encode(&h.concat_bytes[..n]);
            let p = h.concat_bytes.len().min(256);
            h.ascii_preview = ascii_preview(&h.concat_bytes[..p]);
        }
        for (idx, ch) in self.report.rfcomm_channels.iter_mut().enumerate() {
            if !self.sealed_rfcomm_rows.contains(&idx) {
                if ch.peer_addr.is_none() {
                    ch.peer_addr = self.conn_addr.get(&ch.conn_handle).cloned();
                }
                let key = (ch.conn_handle, ch.dlci);
                if let Some(preview) = self.rfcomm_previews.get(&key) {
                    let n = preview.len().min(64);
                    ch.sample_hex = hex::encode(&preview[..n]);
                    ch.ascii_preview = ascii_preview(preview);
                }
            }
        }
        self.report
    }
}

fn ascii_preview(data: &[u8]) -> String {
    data.iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn decode_utf16be(bytes: &[u8]) -> String {
    let chunks = bytes.as_chunks::<2>().0;
    let mut out = String::with_capacity(chunks.len());
    let mut i = 0usize;
    while i < chunks.len() {
        let u = u16::from_be_bytes(chunks[i]);
        i += 1;
        if u == 0 {
            break;
        }
        if (0xd800..=0xdbff).contains(&u) {
            if i < chunks.len() {
                let low = u16::from_be_bytes(chunks[i]);
                if low == 0 {
                    out.push('\u{fffd}');
                    break;
                }
                if (0xdc00..=0xdfff).contains(&low) {
                    i += 1;
                    let cp = 0x1_0000 + (((u as u32 - 0xd800) << 10) | (low as u32 - 0xdc00));
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    continue;
                }
            }
            out.push('\u{fffd}');
        } else if (0xdc00..=0xdfff).contains(&u) {
            out.push('\u{fffd}');
        } else {
            out.push(char::from_u32(u as u32).unwrap_or('\u{fffd}'));
        }
    }
    out
}

fn is_rfcomm_control(raw_ctrl: u8) -> bool {
    let ctrl = raw_ctrl & !0x10;
    matches!(ctrl, 0x2f | 0xef | 0x63 | 0x0f | 0x43 | 0x03)
}

/// GSM 07.10 / 3GPP TS 27.010 CRC-8 (reversed polynomial `0xe0`, init `0xff`).
fn rfcomm_crc8(bytes: &[u8]) -> u8 {
    const POLY: u8 = 0xe0;
    let mut fcs = 0xffu8;
    for &b in bytes {
        fcs ^= b;
        for _ in 0..8 {
            if fcs & 1 != 0 {
                fcs = (fcs >> 1) ^ POLY;
            } else {
                fcs >>= 1;
            }
        }
    }
    0xff - fcs
}

fn rfcomm_fcs_valid(frame: &[u8], lbytes: usize, ctrl: u8, candidate_fcs: u8) -> bool {
    // UIH covers only Address + Control (2 bytes); all other frames cover Address + Control + Length.
    let covered_len = if ctrl == 0xef { 2 } else { 2 + lbytes };
    frame
        .get(..covered_len)
        .is_some_and(|hdr| rfcomm_crc8(hdr) == candidate_fcs)
}

fn looks_like_rfcomm(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    if payload[0] & 1 == 0 {
        return false;
    }
    is_rfcomm_control(payload[1])
}

fn looks_like_obex(payload: &[u8]) -> bool {
    if payload.len() < 3 {
        return false;
    }
    let op = payload[0];
    let len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    matches!(
        op,
        0x80 | 0x81 | 0x02 | 0x82 | 0x03 | 0x83 | 0x85 | 0x86 | 0x87 | 0x0a | 0x8a | 0xff
    ) && len >= 3
}

fn read_btsnoop_datalink(index: &CaptureIndex) -> Option<u32> {
    use std::io::Read as _;
    if index.format != CaptureFormat::Btsnoop {
        return None;
    }
    let mut f = index.open_verified_capture_file().ok()?;
    let mut header = [0u8; 16];
    if f.read_exact(&mut header).is_err() || &header[..8] != b"btsnoop\0" {
        return None;
    }
    Some(u32::from_be_bytes([
        header[12], header[13], header[14], header[15],
    ]))
}

fn read_btsnoop_record_flags_from(
    file: &mut std::fs::File,
    file_offset: u64,
) -> Option<(u32, bool)> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    if file_offset < 24 {
        return None;
    }
    file.seek(SeekFrom::Start(file_offset - 24)).ok()?;
    let mut rh = [0u8; 24];
    file.read_exact(&mut rh).ok()?;
    let flags = u32::from_be_bytes([rh[8], rh[9], rh[10], rh[11]]);
    Some((flags, flags & 0x01 != 0))
}

/// Analyze Bluetooth packets in a capture index.
pub fn analyze_bluetooth(index: &CaptureIndex) -> Result<BtReport, CoreError> {
    analyze_bluetooth_cancellable(index, None)
}

/// Analyze Bluetooth packets with an explicit global OBEX retained-body byte budget.
pub fn analyze_bluetooth_with_budget(
    index: &CaptureIndex,
    max_obex_global_bytes: usize,
) -> Result<BtReport, CoreError> {
    analyze_bluetooth_with_budget_cancellable(index, None, max_obex_global_bytes)
}

/// Cancellable variant of [`analyze_bluetooth`].
pub fn analyze_bluetooth_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Result<BtReport, CoreError> {
    analyze_bluetooth_with_budget_cancellable(index, cancel, MAX_BT_OBEX_GLOBAL_BYTES)
}

fn analyze_bluetooth_with_budget_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
    max_obex_global_bytes: usize,
) -> Result<BtReport, CoreError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Ok(BtReport {
            cancelled: true,
            ..Default::default()
        });
    }
    let mut analyzer = Analyzer::new(index, cancel, max_obex_global_bytes);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CaptureFormat, CaptureIndex, CaptureStats, PacketRecord, ReassemblyConfig};
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn build_bt_index(packets: Vec<(u16, Vec<u8>)>) -> CaptureIndex {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path: PathBuf = std::env::temp_dir().join(format!(
            "futilewire_bt_test_{}_{}.cap",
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

    fn with_dir(dir: u32, hci: Vec<u8>) -> Vec<u8> {
        let mut out = dir.to_be_bytes().to_vec();
        out.extend_from_slice(&hci);
        out
    }

    fn hci_event(event: u8, params: &[u8]) -> Vec<u8> {
        let mut out = vec![0x04, event, params.len() as u8];
        out.extend_from_slice(params);
        out
    }

    fn le_meta(subevent: u8, body: &[u8]) -> Vec<u8> {
        let mut params = vec![subevent];
        params.extend_from_slice(body);
        hci_event(0x3e, &params)
    }

    fn hci_acl(conn: u16, pb: u16, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x02];
        let hdr = (conn & 0x0fff) | (pb << 12);
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn l2cap(cid: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&cid.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn sig_conn_req(psm: u16, scid: u16) -> Vec<u8> {
        let mut out = vec![0x02, 0x01, 0x04, 0x00];
        out.extend_from_slice(&psm.to_le_bytes());
        out.extend_from_slice(&scid.to_le_bytes());
        out
    }

    fn rfcomm_uih(dlci: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((dlci << 2) | 0x01);
        out.push(0xef);
        let len = data.len();
        if len <= 0x7f {
            out.push(((len as u8) << 1) | 0x01);
        } else {
            out.push(((len as u8) & 0x7f) << 1);
            out.push((len >> 7) as u8);
        }
        out.extend_from_slice(data);
        out
    }

    fn obex_utf16_name(name: &str) -> Vec<u8> {
        let mut val = Vec::new();
        for u in name.encode_utf16() {
            val.extend_from_slice(&u.to_be_bytes());
        }
        val.extend_from_slice(&0u16.to_be_bytes());
        let mut out = vec![0x01];
        out.extend_from_slice(&((val.len() + 3) as u16).to_be_bytes());
        out.extend_from_slice(&val);
        out
    }

    fn obex_byte_header(hi: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![hi];
        out.extend_from_slice(&((val.len() + 3) as u16).to_be_bytes());
        out.extend_from_slice(val);
        out
    }

    #[test]
    fn le_advertising_report_parses_name_uuid_manufacturer_rssi() {
        let adv_bytes = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let mut ad = Vec::new();
        ad.push(9);
        ad.push(0x09);
        ad.extend_from_slice(b"test-dev");
        ad.push(3);
        ad.push(0x03);
        ad.extend_from_slice(&0x180du16.to_le_bytes());
        ad.push(5);
        ad.push(0xff);
        ad.extend_from_slice(&0x004cu16.to_le_bytes());
        ad.extend_from_slice(&[0xaa, 0xbb]);
        let mut body = vec![1u8, 0x00, 0x00]; // num, event type, addr type
        body.extend_from_slice(&adv_bytes);
        body.push(ad.len() as u8);
        body.extend_from_slice(&ad);
        body.push((-55i8) as u8);
        let ev = le_meta(0x02, &body);
        let index = build_bt_index(vec![(187, ev)]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.hci_event_packets, 1);
        assert_eq!(report.adv_reports.len(), 1);
        let adv = &report.adv_reports[0];
        assert_eq!(adv.address, "11:22:33:44:55:66");
        assert_eq!(adv.local_name.as_deref(), Some("test-dev"));
        assert_eq!(
            adv.service_uuids,
            vec!["0000180d-0000-1000-8000-00805f9b34fb".to_string()]
        );
        assert_eq!(adv.rssi, Some(-55));
        assert_eq!(adv.manufacturer_hex.as_deref(), Some("4c00aabb"));
        assert_eq!(report.devices.len(), 1);
        let d = &report.devices[0];
        assert!(d.is_ble);
        assert_eq!(d.name.as_deref(), Some("test-dev"));
        assert_eq!(d.rssi_last, Some(-55));
        assert_eq!(d.adv_count, 1);
        assert_eq!(d.manufacturer_ids, vec!["0x004c".to_string()]);
    }

    #[test]
    fn link_type_200_direction_header_and_acl_l2cap_reassembly() {
        let peer = [0x66u8, 0x55, 0x44, 0x33, 0x22, 0x11];
        let mut cc = vec![0x00];
        cc.extend_from_slice(&0x0040u16.to_le_bytes());
        cc.push(0x00); // role
        cc.push(0x00); // addr type
        cc.extend_from_slice(&peer);
        cc.extend_from_slice(&[0u8; 4]); // interval etc
        let ev = le_meta(0x01, &cc);
        // ATT Write Request fragmented over two ACL packets.
        let att = vec![0x12, 0x15, 0x00, b'a', b'b', b'c'];
        let l2 = l2cap(0x0004, &att);
        let split = 5usize;
        let first = hci_acl(0x0040, 0x02, &l2[..split]);
        let second = hci_acl(0x0040, 0x01, &l2[split..]);
        let index = build_bt_index(vec![(201, with_dir(1, ev)), (187, first), (187, second)]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.total_bt_packets, 3);
        assert_eq!(report.hci_event_packets, 1);
        assert_eq!(report.hci_acl_packets, 2);
        assert_eq!(report.l2cap_packets, 1);
        assert_eq!(report.att_packets, 1);
        assert_eq!(report.att_handles.len(), 1);
        let h = &report.att_handles[0];
        assert_eq!(h.conn_handle, 0x0040);
        assert_eq!(h.peer_addr.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(h.att_handle, 0x0015);
        assert_eq!(h.write_count, 1);
        assert_eq!(h.total_bytes, 3);
        assert_eq!(h.sample_hex, "616263");
        assert_eq!(h.ascii_preview, "abc");
    }

    #[test]
    fn att_read_write_notify_grouping() {
        let write = vec![0x12, 0x15, 0x00, b'a', b'b', b'c'];
        let read_req = vec![0x0a, 0x15, 0x00];
        let read_resp = {
            let mut v = vec![0x0b];
            v.extend_from_slice(b"1234");
            v
        };
        let notify = vec![0x1b, 0x15, 0x00, b'x', b'y', b'z'];
        let index = build_bt_index(vec![
            (187, hci_acl(1, 0, &l2cap(0x0004, &write))),
            (187, hci_acl(1, 0, &l2cap(0x0004, &read_req))),
            (187, hci_acl(1, 0, &l2cap(0x0004, &read_resp))),
            (187, hci_acl(1, 0, &l2cap(0x0004, &notify))),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.att_packets, 4);
        assert_eq!(report.att_handles.len(), 1);
        let h = &report.att_handles[0];
        assert_eq!(h.read_count, 1);
        assert_eq!(h.write_count, 1);
        assert_eq!(h.notify_count, 1);
        assert_eq!(h.indicate_count, 0);
        assert_eq!(h.total_bytes, 10);
        assert_eq!(h.concat_bytes, b"abc1234xyz");
        assert_eq!(h.sample_hex, hex::encode(b"abc1234xyz"));
        assert_eq!(h.ascii_preview, "abc1234xyz");
    }

    #[test]
    fn rfcomm_uih_and_obex_put_artifact() {
        let peer = [0x66u8, 0x55, 0x44, 0x33, 0x22, 0x11];
        let mut cc = vec![0x00];
        cc.extend_from_slice(&0x0020u16.to_le_bytes());
        cc.push(0x00);
        cc.push(0x00);
        cc.extend_from_slice(&peer);
        cc.extend_from_slice(&[0u8; 4]);
        let conn = le_meta(0x01, &cc);
        let sig = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));

        let mut headers = Vec::new();
        headers.extend_from_slice(&obex_utf16_name("note.txt"));
        headers.extend_from_slice(&obex_byte_header(0x42, b"text/plain"));
        headers.extend_from_slice(&obex_byte_header(0x48, b"hello "));
        headers.extend_from_slice(&obex_byte_header(0x49, b"world"));
        let total = 3 + headers.len();
        let mut obex = Vec::new();
        obex.push(0x82);
        obex.extend_from_slice(&(total as u16).to_be_bytes());
        obex.extend_from_slice(&headers);
        let frames = rfcomm_uih(3, &obex);
        let index = build_bt_index(vec![
            (187, conn),
            (187, hci_acl(0x0020, 0x00, &sig)),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &frames))),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.rfcomm_packets, 1);
        assert_eq!(report.obex_packets, 1);
        assert_eq!(report.rfcomm_channels.len(), 1);
        let ch = &report.rfcomm_channels[0];
        assert_eq!(ch.conn_handle, 0x0020);
        assert_eq!(ch.dlci, 3);
        assert_eq!(ch.direction_tx_bytes, obex.len() as u64);
        assert_eq!(ch.frame_count, 1);
        assert_eq!(ch.peer_addr.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(report.obex_files.len(), 1);
        let f = &report.obex_files[0];
        assert_eq!(f.source_proto, "rfcomm");
        assert_eq!(f.conn_handle, 0x0020);
        assert_eq!(f.dlci, Some(3));
        let art = &f.artifact;
        assert_eq!(art.filename, "note.txt");
        assert_eq!(art.declared_mime, "text/plain");
        assert_eq!(art.data, b"hello world");
        assert_eq!(art.size, 11);
        let digest = Sha256::digest(b"hello world");
        assert_eq!(art.sha256, hex::encode(digest));
        assert_eq!(art.source, crate::extract::ArtifactSource::BluetoothObex);
    }

    #[test]
    fn classic_hid_report_parsed() {
        let sig_ctrl = l2cap(0x0001, &sig_conn_req(0x0011, 0x0041));
        let sig_intr = l2cap(0x0001, &sig_conn_req(0x0013, 0x0042));
        let hid_report = l2cap(0x0042, &[0xa1, 0x01, 0x02, 0x03]);
        let index = build_bt_index(vec![
            (187, hci_acl(0x0030, 0x00, &sig_ctrl)),
            (187, hci_acl(0x0030, 0x00, &sig_intr)),
            (187, hci_acl(0x0030, 0x00, &hid_report)),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.hid_packets, 1);
        assert_eq!(report.hid_reports.len(), 1);
        let r = &report.hid_reports[0];
        assert_eq!(r.source, "classic_hid");
        assert_eq!(r.conn_handle, 0x0030);
        assert_eq!(r.data_hex, "010203");
        assert_eq!(r.len, 3);
    }

    #[test]
    fn malformed_and_truncated_bluetooth_packets_do_not_panic() {
        let index = build_bt_index(vec![
            (201, vec![0, 0]),
            (201, with_dir(1, vec![0x04, 0x3e])),
            (187, vec![0x02, 0x01]),
            (187, vec![0x02, 0x01, 0x00, 0xff, 0xff, 0x01, 0x02]),
            (187, vec![0x04, 0x3e, 0x02, 0x02, 0x00]),
            (187, vec![0x04, 0x3e, 0x05, 0x0d, 0x00, 0x01]),
            (
                187,
                vec![0x02, 0x01, 0x00, 0x04, 0x00, 0x03, 0x00, 0x10, 0x00],
            ),
            (195, vec![0x01]),
            (200, vec![0x01]),
            (251, vec![0xde, 0xad, 0xbe, 0xef]),
            (254, vec![0x00, 0x00, 0x00, 0x02, 0x03, 0x0c, 0x00]),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.total_bt_packets, 9);
        assert_eq!(report.hci_cmd_packets, 1);
        assert!(!report.notes.is_empty());
        assert!(!report.tshark_enriched);
    }

    #[test]
    fn non_bluetooth_linktypes_195_and_200_are_ignored() {
        let index = build_bt_index(vec![
            (195, vec![0x01, 0x03, 0x0c, 0x00]),
            (200, vec![0x00, 0x00, 0x00, 0x01, 0x04, 0x0e, 0x04, 0x01]),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.total_bt_packets, 0);
        let p195 = crate::protocols::parse_packet(&[0x01, 0x03, 0x0c, 0x00], 195);
        assert_eq!(p195.proto_flags & crate::model::proto::BLUETOOTH, 0);
        let p200 = crate::protocols::parse_packet(&[0x00, 0x00, 0x00, 0x01, 0x04], 200);
        assert_eq!(p200.proto_flags & crate::model::proto::BLUETOOTH, 0);
    }

    #[test]
    fn linux_monitor_254_dispatches_cmd_and_acl() {
        let mut cmd = vec![0x00, 0x00, 0x00, 0x02, 0x03, 0x0c, 0x00];
        let mut acl = vec![0x00, 0x00, 0x00, 0x05];
        acl.extend_from_slice(
            &hci_acl(0x0001, 0x00, &l2cap(0x0004, &[0x12, 0x05, 0x00, b'A']))[1..],
        );
        let index = build_bt_index(vec![
            (linktype::BLUETOOTH_LINUX_MONITOR, std::mem::take(&mut cmd)),
            (linktype::BLUETOOTH_LINUX_MONITOR, acl),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.total_bt_packets, 2);
        assert_eq!(report.hci_cmd_packets, 1);
        assert_eq!(report.hci_acl_packets, 1);
        assert_eq!(report.att_packets, 1);
    }

    #[test]
    fn acl_pb_complete_pdu_0b11_parses_att() {
        let index = build_bt_index(vec![(
            linktype::BLUETOOTH_HCI_H4,
            hci_acl(
                0x0001,
                0x03,
                &l2cap(0x0004, &[0x12, 0x09, 0x00, b'O', b'K']),
            ),
        )]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.l2cap_packets, 1);
        assert_eq!(report.att_packets, 1);
        assert_eq!(report.att_handles.len(), 1);
        assert_eq!(report.att_handles[0].ascii_preview, "OK");
    }

    #[test]
    fn non_obex_rfcomm_frames_do_not_exhaust_obex_slots() {
        let mut pkts = Vec::new();
        for i in 0..300u16 {
            let dlci = ((i % 30) + 1) as u8;
            let addr = (dlci << 2) | 0x03;
            let payload = b"AT+CGMI\r\n";
            let mut rfcomm = vec![addr, 0xef, ((payload.len() as u8) << 1) | 1];
            rfcomm.extend_from_slice(payload);
            pkts.push((
                linktype::BLUETOOTH_HCI_H4,
                hci_acl(i + 1, 0x00, &l2cap(0x0040, &rfcomm)),
            ));
        }
        let index = build_bt_index(pkts);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.obex_packets, 0);
        assert!(report.obex_files.is_empty());
    }

    #[test]
    fn le_extended_advertising_rssi_uses_strict_offset_13() {
        let addr = [0x66u8, 0x55, 0x44, 0x33, 0x22, 0x11];
        let mut body = vec![1u8];
        let mut record = vec![0u8; 24];
        record[0] = 0;
        record[1] = 0;
        record[2] = 0; // addr_type
        record[3..9].copy_from_slice(&addr);
        record[13] = 0; // RSSI = 0 dBm
        record[14] = 0xff; // periodic advertising interval low byte
        record[23] = 0; // data_len
        body.extend_from_slice(&record);
        let ev = le_meta(0x0d, &body);
        let index = build_bt_index(vec![(187, ev)]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.adv_reports.len(), 1);
        let adv = &report.adv_reports[0];
        assert_eq!(adv.address, "11:22:33:44:55:66");
        assert_eq!(adv.rssi, Some(0));
        assert_eq!(report.devices[0].rssi_last, Some(0));
    }

    #[test]
    fn rfcomm_two_fcsless_frames_and_fcs_frames_parse_without_desync() {
        let sig = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));

        // Two FCS-less frames packed into a single L2CAP payload.
        let mut payload = rfcomm_uih(3, b"abc");
        payload.extend_from_slice(&rfcomm_uih(4, b"def"));
        let index = build_bt_index(vec![
            (187, hci_acl(0x0020, 0x00, &sig)),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &payload))),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.rfcomm_packets, 2);
        assert_eq!(report.rfcomm_channels.len(), 2);
        let ch3 = report
            .rfcomm_channels
            .iter()
            .find(|c| c.dlci == 3)
            .expect("dlci 3 channel");
        let ch4 = report
            .rfcomm_channels
            .iter()
            .find(|c| c.dlci == 4)
            .expect("dlci 4 channel");
        assert_eq!(ch3.direction_tx_bytes, 3);
        assert_eq!(ch4.direction_tx_bytes, 3);

        // Single frame with real TS 27.010 CRC-8 FCS, followed by a separate FCS-less frame.
        let mut pcf = rfcomm_uih(3, b"abc");
        pcf.push(rfcomm_crc8(&pcf[..2]));
        let p2 = rfcomm_uih(3, b"def");
        let index2 = build_bt_index(vec![
            (187, hci_acl(0x0020, 0x00, &sig)),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &pcf))),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &p2))),
        ]);
        let report2 = analyze_bluetooth(&index2).expect("analyze");
        assert_eq!(report2.rfcomm_packets, 2);
        assert_eq!(report2.rfcomm_channels.len(), 1);
        assert_eq!(report2.rfcomm_channels[0].frame_count, 2);
        assert_eq!(report2.rfcomm_channels[0].direction_tx_bytes, 6);

        // Two concatenated frames, each followed by its real CRC-8 FCS byte (including odd FCS).
        let mut multi = rfcomm_uih(3, b"abc");
        multi.push(rfcomm_crc8(&multi[..2]));
        let f2 = rfcomm_uih(4, b"def");
        let f2_fcs = rfcomm_crc8(&f2[..2]);
        multi.extend_from_slice(&f2);
        multi.push(f2_fcs);
        let index3 = build_bt_index(vec![
            (187, hci_acl(0x0020, 0x00, &sig)),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &multi))),
        ]);
        let report3 = analyze_bluetooth(&index3).expect("analyze");
        assert_eq!(report3.rfcomm_packets, 2);
        assert_eq!(report3.rfcomm_channels.len(), 2);

        // Fragment split right after the first byte of the second frame (must NOT drop addr byte).
        let mut split_a = rfcomm_uih(3, b"abc");
        let second = rfcomm_uih(4, b"def");
        split_a.push(second[0]);
        let split_b = second[1..].to_vec();
        assert_ne!(
            rfcomm_crc8(&split_a[..2]),
            second[0],
            "test fixture requires non-FCS address byte"
        );
        let index4 = build_bt_index(vec![
            (187, hci_acl(0x0020, 0x00, &sig)),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &split_a))),
            (187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &split_b))),
        ]);
        let report4 = analyze_bluetooth(&index4).expect("analyze");
        assert_eq!(report4.rfcomm_packets, 2);
        assert_eq!(report4.rfcomm_channels.len(), 2);
        assert_eq!(
            report3
                .rfcomm_channels
                .iter()
                .find(|c| c.dlci == 3)
                .expect("dlci 3")
                .direction_tx_bytes,
            3
        );
        assert_eq!(
            report3
                .rfcomm_channels
                .iter()
                .find(|c| c.dlci == 4)
                .expect("dlci 4")
                .direction_tx_bytes,
            3
        );
    }

    fn obex_put_packet(name: &str, body: &[u8], complete: bool) -> Vec<u8> {
        let mut headers = obex_utf16_name(name);
        let (opcode, body_hi) = if complete {
            (0x82u8, 0x49u8)
        } else {
            (0x02u8, 0x48u8)
        };
        headers.extend_from_slice(&obex_byte_header(body_hi, body));
        let total = 3 + headers.len();
        let mut packet = vec![opcode];
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&headers);
        packet
    }

    #[test]
    fn obex_global_retained_body_budget_is_enforced_across_streams() {
        let sig = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));
        let mut packets = vec![(187, hci_acl(0x0020, 0x00, &sig))];
        for (dlci, name, byte) in [
            (3u8, "1.bin", b'A'),
            (4u8, "2.bin", b'B'),
            (5u8, "3.bin", b'C'),
        ] {
            let obex = obex_put_packet(name, &[byte; 100], true);
            let frames = rfcomm_uih(dlci, &obex);
            packets.push((187, hci_acl(0x0020, 0x00, &l2cap(0x0040, &frames))));
        }
        let index = build_bt_index(packets);
        let report = analyze_bluetooth_with_budget(&index, 250).expect("analyze");
        assert!(report.obex_truncated);
        let total: usize = report
            .obex_files
            .iter()
            .map(|f| f.artifact.data.len())
            .sum();
        assert_eq!(total, 250);
        assert!(total <= 250);
        assert_eq!(report.obex_files.len(), 3);
        let sizes: Vec<usize> = report
            .obex_files
            .iter()
            .map(|f| f.artifact.data.len())
            .collect();
        assert_eq!(sizes, vec![100, 100, 50]);
        assert!(report.obex_files[2].artifact.truncated);
    }

    fn le_conn_event(handle: u16, addr: [u8; 6]) -> Vec<u8> {
        let mut body = vec![0x00];
        body.extend_from_slice(&handle.to_le_bytes());
        body.push(0x00); // role
        body.push(0x00); // addr type
        body.extend_from_slice(&addr);
        body.extend_from_slice(&[0u8; 4]);
        le_meta(0x01, &body)
    }

    #[test]
    fn connection_handle_reuse_and_disconnect_keep_peer_state_isolated() {
        const ADDR_A: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        const ADDR_B: [u8; 6] = [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa];
        const ADDR_C: [u8; 6] = [0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a];
        let handle = 0x0020u16;
        let sig = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));
        let att_row = |data: &[u8]| {
            let mut payload = vec![0x12, 0x15, 0x00];
            payload.extend_from_slice(data);
            l2cap(0x0004, &payload)
        };
        let att_read_req = l2cap(0x0004, &[0x0a, 0x16, 0x00]);
        let packets = vec![
            (187, le_conn_event(handle, ADDR_A)),
            (187, hci_acl(handle, 0x00, &att_row(b"AAA"))),
            (187, hci_acl(handle, 0x00, &att_read_req)),
            (187, hci_acl(handle, 0x00, &sig)),
            (
                187,
                hci_acl(
                    handle,
                    0x00,
                    &l2cap(
                        0x0040,
                        &rfcomm_uih(3, &obex_put_packet("a.txt", b"AAA", false)),
                    ),
                ),
            ),
            // Reuse the same handle with a new connection without a disconnect event.
            (187, le_conn_event(handle, ADDR_B)),
            (187, hci_acl(handle, 0x00, &att_row(b"BBB"))),
            (187, hci_acl(handle, 0x00, &sig)),
            (
                187,
                hci_acl(
                    handle,
                    0x00,
                    &l2cap(
                        0x0040,
                        &rfcomm_uih(3, &obex_put_packet("b.txt", b"BBB", true)),
                    ),
                ),
            ),
            // Disconnect then reuse with device C.
            (187, hci_event(0x05, &[0x00, 0x20, 0x00])),
            (187, le_conn_event(handle, ADDR_C)),
            (187, hci_acl(handle, 0x00, &att_row(b"CCC"))),
            (187, hci_acl(handle, 0x00, &sig)),
            (
                187,
                hci_acl(
                    handle,
                    0x00,
                    &l2cap(
                        0x0040,
                        &rfcomm_uih(3, &obex_put_packet("c.txt", b"CCC", true)),
                    ),
                ),
            ),
        ];
        let index = build_bt_index(packets);
        let report = analyze_bluetooth(&index).expect("analyze");

        let rows_15: Vec<_> = report
            .att_handles
            .iter()
            .filter(|h| h.att_handle == 0x0015)
            .collect();
        assert_eq!(rows_15.len(), 3);
        for (peer, expected) in [
            (Some("11:22:33:44:55:66"), &b"AAA"[..]),
            (Some("aa:bb:cc:dd:ee:ff"), &b"BBB"[..]),
            (Some("0a:0b:0c:0d:0e:0f"), &b"CCC"[..]),
        ] {
            let row = rows_15
                .iter()
                .find(|h| h.peer_addr.as_deref() == peer)
                .unwrap_or_else(|| panic!("missing ATT row for peer {peer:?}"));
            assert_eq!(row.concat_bytes, expected);
            assert_eq!(row.write_count, 1);
            assert_eq!(row.total_bytes, 3);
        }
        // Device A's pending read request was cleared on handle reuse.
        let row_16 = report
            .att_handles
            .iter()
            .find(|h| h.att_handle == 0x0016)
            .expect("A handle 0x16 row");
        assert_eq!(row_16.peer_addr.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(row_16.read_count, 0);
        assert_eq!(row_16.total_bytes, 0);

        assert_eq!(report.rfcomm_channels.len(), 3);
        let ch_a = report
            .rfcomm_channels
            .iter()
            .find(|c| c.peer_addr.as_deref() == Some("11:22:33:44:55:66"))
            .expect("A RFCOMM channel");
        let ch_b = report
            .rfcomm_channels
            .iter()
            .find(|c| c.peer_addr.as_deref() == Some("aa:bb:cc:dd:ee:ff"))
            .expect("B RFCOMM channel");
        let ch_c = report
            .rfcomm_channels
            .iter()
            .find(|c| c.peer_addr.as_deref() == Some("0a:0b:0c:0d:0e:0f"))
            .expect("C RFCOMM channel");
        for ch in [ch_a, ch_b, ch_c] {
            assert_eq!(ch.dlci, 3);
            assert_eq!(ch.frame_count, 1);
        }
        assert!(!ch_a.sample_hex.is_empty());
        assert_ne!(ch_a.sample_hex, ch_b.sample_hex);
        assert_ne!(ch_b.sample_hex, ch_c.sample_hex);

        assert_eq!(report.obex_files.len(), 2);
        let file_b = report
            .obex_files
            .iter()
            .find(|f| f.artifact.filename == "b.txt")
            .expect("B OBEX file");
        assert_eq!(file_b.artifact.data, b"BBB");
        let file_c = report
            .obex_files
            .iter()
            .find(|f| f.artifact.filename == "c.txt")
            .expect("C OBEX file");
        assert_eq!(file_c.artifact.data, b"CCC");
        assert!(
            !report
                .obex_files
                .iter()
                .any(|f| f.artifact.filename == "a.txt")
        );
    }

    #[test]
    fn rfcomm_extended_2byte_length_and_bidirectional_obex_isolated() {
        let sig = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));

        // TX PUT packet > 127 bytes exercises RFCOMM 2-byte extended length encoding.
        let tx_payload = vec![b'T'; 180];
        let mut tx_obex = Vec::new();
        tx_obex.extend_from_slice(&obex_utf16_name("tx_big.bin"));
        tx_obex.extend_from_slice(&obex_byte_header(0x48, &tx_payload));
        let mut tx_pkt = vec![0x02, 0x00, 0x00];
        tx_pkt.extend_from_slice(&tx_obex);
        let tx_len = tx_pkt.len() as u16;
        tx_pkt[1..3].copy_from_slice(&tx_len.to_be_bytes());
        assert!(tx_pkt.len() > 127);

        // RX PUT starts and finishes before TX sends its final end-of-body chunk.
        let mut rx_put = vec![0x82, 0x00, 0x00];
        rx_put.extend_from_slice(&obex_utf16_name("rx.txt"));
        rx_put.extend_from_slice(&obex_byte_header(0x49, b"RXDATA"));
        let rx_len = rx_put.len() as u16;
        rx_put[1..3].copy_from_slice(&rx_len.to_be_bytes());

        let mut tx_end = vec![0x82, 0x00, 0x00];
        tx_end.extend_from_slice(&obex_byte_header(0x49, b"END"));
        let tx_end_len = tx_end.len() as u16;
        tx_end[1..3].copy_from_slice(&tx_end_len.to_be_bytes());

        let index = build_bt_index(vec![
            (187, hci_acl(0x0030, 0x00, &sig)),
            (
                201,
                [0u8, 0, 0, 0]
                    .into_iter()
                    .chain(hci_acl(
                        0x0030,
                        0x00,
                        &l2cap(0x0040, &rfcomm_uih(3, &tx_pkt)),
                    ))
                    .collect(),
            ),
            (
                201,
                [0u8, 0, 0, 1]
                    .into_iter()
                    .chain(hci_acl(
                        0x0030,
                        0x00,
                        &l2cap(0x0040, &rfcomm_uih(3, &rx_put)),
                    ))
                    .collect(),
            ),
            (
                201,
                [0u8, 0, 0, 0]
                    .into_iter()
                    .chain(hci_acl(
                        0x0030,
                        0x00,
                        &l2cap(0x0040, &rfcomm_uih(3, &tx_end)),
                    ))
                    .collect(),
            ),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.obex_files.len(), 2);
        let rx_file = report
            .obex_files
            .iter()
            .find(|f| f.artifact.filename == "rx.txt")
            .expect("rx.txt");
        assert_eq!(rx_file.artifact.data, b"RXDATA");
        let tx_file = report
            .obex_files
            .iter()
            .find(|f| f.artifact.filename == "tx_big.bin")
            .expect("tx_big.bin");
        assert_eq!(tx_file.artifact.data.len(), 183);
        assert!(tx_file.artifact.data.ends_with(b"END"));
    }

    #[test]
    fn l2cap_disconnect_clears_reused_cid_and_att_discovery_is_recorded() {
        let sig_rfcomm = l2cap(0x0001, &sig_conn_req(0x0003, 0x0040));
        // L2CAP Disconnection Request (0x06): id=2, len=4, dcid=0x0040, scid=0x0040
        let mut disc = vec![0x06, 0x02, 0x04, 0x00];
        disc.extend_from_slice(&0x0040u16.to_le_bytes());
        disc.extend_from_slice(&0x0040u16.to_le_bytes());
        let sig_disc = l2cap(0x0001, &disc);
        // Re-open same CID 0x0040 for classic HID Interrupt PSM (0x0013)
        let sig_hid = l2cap(0x0001, &sig_conn_req(0x0013, 0x0040));
        let hid_pkt = l2cap(0x0040, &[0xa1, 0x01, 0x02, 0x03]);
        // ATT Find Information Response (0x05, fmt=1, handle=0x0010, uuid=0x2a4d)
        let att_find_info = l2cap(0x0004, &[0x05, 0x01, 0x10, 0x00, 0x4d, 0x2a]);
        let index = build_bt_index(vec![
            (187, hci_acl(0x0020, 0x00, &sig_rfcomm)),
            (187, hci_acl(0x0020, 0x00, &sig_disc)),
            (187, hci_acl(0x0020, 0x00, &sig_hid)),
            (187, hci_acl(0x0020, 0x00, &hid_pkt)),
            (187, hci_acl(0x0020, 0x00, &att_find_info)),
        ]);
        let report = analyze_bluetooth(&index).expect("analyze");
        assert_eq!(report.hid_packets, 1);
        assert_eq!(report.rfcomm_packets, 0);
        assert!(report.att_handles.iter().any(|h| h.att_handle == 0x0010));
    }

    #[test]
    fn missing_bt_capture_file_returns_io_error() {
        let mut index = build_bt_index(vec![(187, vec![0x01, 0x03, 0x0c, 0x00])]);
        let _ = std::fs::remove_file(&index.path);
        index.path = std::env::temp_dir().join("futilewire_definitely_missing_bt.log");
        assert!(analyze_bluetooth(&index).is_err());
    }

    #[test]
    fn repeated_l2cap_open_close_does_not_leak_bucket_entries() {
        let index = build_bt_index(Vec::new());
        let mut a = Analyzer::new(&index, None, MAX_BT_OBEX_GLOBAL_BYTES);
        for _ in 0..100 {
            let open = sig_conn_req(0x0003, 0x0040);
            let mut disc = vec![0x06, 0x02, 0x04, 0x00];
            disc.extend_from_slice(&0x0040u16.to_le_bytes());
            disc.extend_from_slice(&0x0040u16.to_le_bytes());
            a.handle_signaling(&open, 0x0020, true);
            a.handle_signaling(&disc, 0x0020, true);
        }
        assert!(a.l2cap_psm.is_empty());
        assert!(a.l2cap_cids_by_conn.is_empty());
    }
}
