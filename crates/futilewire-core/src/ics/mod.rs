//! ICS / OT protocol forensics: Modbus TCP, S7comm, IEC-104, DNP3,
//! EtherNet/IP + CIP, BACnet/IP and OPC UA Binary.
//!
//! All scans use read-only packet access, bounded reassembly and hard caps on
//! stored events, anomalies, devices and total scanned bytes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, proto};
use crate::protocols::{parse_packet, reparse_reassembled};
use crate::web_audit::Severity;

mod parsers;
#[cfg(test)]
mod tests;

use self::parsers::{ParsedAnomaly, ParsedIcsFrame};
pub use self::parsers::{dnp3_crc16, probe_ics_packet};

/// Maximum stored ICS events.
pub const MAX_ICS_EVENTS: usize = 2_000;
/// Maximum stored ICS anomalies.
pub const MAX_ICS_ANOMALIES: usize = 512;
/// Maximum stored ICS devices.
pub const MAX_ICS_DEVICES: usize = 512;
/// Maximum tracked Modbus source flows for context anomaly detection.
pub const MAX_ICS_TRACKED_FLOWS: usize = 2_048;
/// Maximum reassembled bytes scanned per TCP direction.
pub const MAX_ICS_STREAM_BYTES: usize = 256 * 1024;
/// Maximum total payload bytes scanned across the capture.
pub const MAX_ICS_TOTAL_SCAN_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of informational notes retained in the report.
pub const MAX_ICS_NOTES: usize = 64;

const MAX_REASM_SEGMENTS_PER_DIR: usize = 4_096;
const MODBUS_EXC_BURST_THRESHOLD: u32 = 5;
const MODBUS_SCAN_ADDR_THRESHOLD: usize = 16;
const MAX_MODBUS_SCAN_ADDRS_PER_SRC: usize = 1_024;

/// Supported ICS/OT protocol families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IcsProtocol {
    ModbusTcp,
    S7comm,
    Iec104,
    Dnp3,
    EtherNetIp,
    BacnetIp,
    OpcUa,
}

impl IcsProtocol {
    /// Human-readable protocol label.
    pub fn label(self) -> &'static str {
        match self {
            Self::ModbusTcp => "Modbus TCP",
            Self::S7comm => "S7comm",
            Self::Iec104 => "IEC-104",
            Self::Dnp3 => "DNP3",
            Self::EtherNetIp => "EtherNet/IP + CIP",
            Self::BacnetIp => "BACnet/IP",
            Self::OpcUa => "OPC UA",
        }
    }

    /// Stable short identifier for JSON / CLI summaries.
    pub fn short_name(self) -> &'static str {
        match self {
            Self::ModbusTcp => "modbus",
            Self::S7comm => "s7comm",
            Self::Iec104 => "iec104",
            Self::Dnp3 => "dnp3",
            Self::EtherNetIp => "enip",
            Self::BacnetIp => "bacnet",
            Self::OpcUa => "opcua",
        }
    }
}

const ALL_PROTOCOLS: [IcsProtocol; 7] = [
    IcsProtocol::ModbusTcp,
    IcsProtocol::S7comm,
    IcsProtocol::Iec104,
    IcsProtocol::Dnp3,
    IcsProtocol::EtherNetIp,
    IcsProtocol::BacnetIp,
    IcsProtocol::OpcUa,
];

/// One decoded ICS operation event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsEvent {
    pub frame_number: u32,
    pub stream_id: Option<u32>,
    pub ts_rel_us: i64,
    pub protocol: IcsProtocol,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub operation: String,
    pub function_code: Option<u16>,
    pub unit_or_addr: Option<String>,
    pub detail: String,
    pub is_control_or_write: bool,
}

/// One ICS anomaly with ATT&CK for ICS mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsAnomaly {
    pub protocol: IcsProtocol,
    pub severity: Severity,
    pub rule_id: String,
    pub title: String,
    pub detail: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub frame_number: u32,
    pub stream_id: Option<u32>,
    pub count: u32,
    pub attack_tactic: String,
    pub attack_technique: String,
}

/// Aggregated per-endpoint ICS device view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsDevice {
    pub ip: String,
    pub protocols: Vec<IcsProtocol>,
    pub role: String,
    pub ports: Vec<u16>,
    pub event_count: u64,
    pub write_or_control_count: u64,
    pub anomaly_count: u64,
}

/// Aggregated per-protocol statistics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsProtocolSummary {
    pub protocol: IcsProtocol,
    pub event_count: u64,
    pub write_or_control_count: u64,
    pub anomaly_count: u64,
}

/// Complete ICS analysis report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsReport {
    pub total_events: u64,
    pub total_anomalies: u64,
    pub events_truncated: bool,
    pub anomalies_truncated: bool,
    pub devices_truncated: bool,
    pub scan_truncated: bool,
    pub protocol_summaries: Vec<IcsProtocolSummary>,
    pub devices: Vec<IcsDevice>,
    pub events: Vec<IcsEvent>,
    pub anomalies: Vec<IcsAnomaly>,
    pub notes: Vec<String>,
}

/// Lightweight per-packet ICS probe result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketIcsMatch {
    pub protocol: IcsProtocol,
    pub func_code: Option<u16>,
    pub unit_or_addr: Option<u16>,
}

#[derive(Clone, Debug, Default)]
struct ProtoAccum {
    event_count: u64,
    write_or_control_count: u64,
    anomaly_count: u64,
}

struct DeviceAccum {
    ip: String,
    protocols: Vec<IcsProtocol>,
    role: String,
    ports: Vec<u16>,
    event_count: u64,
    write_or_control_count: u64,
    anomaly_count: u64,
}

struct ModbusExcTrack {
    count: u32,
    emitted: bool,
}

struct ModbusScanTrack {
    addrs: HashSet<u16>,
    emitted: bool,
}

fn bump_modbus_exc_track(track: &mut ModbusExcTrack) -> Option<u32> {
    track.count = track.count.saturating_add(1);
    if track.count >= MODBUS_EXC_BURST_THRESHOLD && !track.emitted {
        track.emitted = true;
        Some(track.count)
    } else {
        None
    }
}

fn bump_modbus_scan_track(track: &mut ModbusScanTrack, addr: u16) -> Option<usize> {
    if track.addrs.len() < MAX_MODBUS_SCAN_ADDRS_PER_SRC {
        track.addrs.insert(addr);
    }
    if track.addrs.len() >= MODBUS_SCAN_ADDR_THRESHOLD && !track.emitted {
        track.emitted = true;
        Some(track.addrs.len())
    } else {
        None
    }
}

struct EventMeta<'a> {
    frame_number: u32,
    stream_id: Option<u32>,
    ts_rel_us: i64,
    protocol: IcsProtocol,
    src_ip: &'a str,
    dst_ip: &'a str,
    src_port: u16,
    dst_port: u16,
}

struct Analyzer<'a> {
    file: File,
    cancel: Option<&'a AtomicBool>,
    events: Vec<IcsEvent>,
    anomalies: Vec<IcsAnomaly>,
    total_events: u64,
    total_anomalies: u64,
    events_truncated: bool,
    anomalies_truncated: bool,
    devices_truncated: bool,
    scan_truncated: bool,
    total_scan_bytes: usize,
    devices: Vec<DeviceAccum>,
    device_index: HashMap<String, usize>,
    proto_stats: BTreeMap<IcsProtocol, ProtoAccum>,
    modbus_exc_track: HashMap<String, HashMap<String, ModbusExcTrack>>,
    modbus_exc_flow_count: usize,
    modbus_scan_track: HashMap<String, ModbusScanTrack>,
    notes: Vec<String>,
    notes_overflow: usize,
    stopped: bool,
    cancel_noted: bool,
}

/// Analyze ICS/OT traffic in a capture index without cancellation.
pub fn analyze_ics(index: &CaptureIndex) -> Result<IcsReport, CoreError> {
    analyze_ics_cancellable(index, None)
}

/// Analyze ICS/OT traffic with an optional cooperative cancellation flag.
///
/// If cancelled mid-scan, a partial report is returned with an explanatory
/// note rather than an error.
pub fn analyze_ics_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Result<IcsReport, CoreError> {
    let file = index.open_verified_capture_file()?;
    let mut analyzer = Analyzer::new(file, cancel);
    analyzer.scan_streams(index);
    if !analyzer.stopped {
        analyzer.scan_packets(index);
    }
    Ok(analyzer.finish())
}

impl<'a> Analyzer<'a> {
    fn new(file: File, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            file,
            cancel,
            events: Vec::new(),
            anomalies: Vec::new(),
            total_events: 0,
            total_anomalies: 0,
            events_truncated: false,
            anomalies_truncated: false,
            devices_truncated: false,
            scan_truncated: false,
            total_scan_bytes: 0,
            devices: Vec::new(),
            device_index: HashMap::new(),
            proto_stats: BTreeMap::new(),
            modbus_exc_track: HashMap::new(),
            modbus_exc_flow_count: 0,
            modbus_scan_track: HashMap::new(),
            notes: Vec::new(),
            notes_overflow: 0,
            stopped: false,
            cancel_noted: false,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn push_note(&mut self, note: String) {
        if self.notes.len() + 1 < MAX_ICS_NOTES {
            self.notes.push(note);
            return;
        }
        self.notes_overflow = self.notes_overflow.saturating_add(1);
        let summary = format!("另有 {} 条提示因数量上限未单独列出。", self.notes_overflow);
        if self.notes.len() >= MAX_ICS_NOTES {
            self.notes[MAX_ICS_NOTES - 1] = summary;
        } else {
            self.notes.push(summary);
        }
    }

    fn mark_cancelled(&mut self) {
        if !self.cancel_noted {
            self.cancel_noted = true;
            self.push_note("扫描已取消，返回部分结果。".to_string());
        }
        self.stopped = true;
    }

    fn scan_streams(&mut self, index: &CaptureIndex) {
        if self.is_cancelled() {
            self.mark_cancelled();
            return;
        }
        for stream in &index.streams {
            if self.stopped {
                break;
            }
            if self.is_cancelled() {
                self.mark_cancelled();
                break;
            }
            if stream.proto != TransportProto::Tcp {
                continue;
            }
            let Some(protocol) = protocol_for_tcp_ports(stream.src_port, stream.dst_port) else {
                continue;
            };
            let pkt_list = index.packets_for_stream(stream.id);
            if pkt_list.is_empty() {
                continue;
            }
            let max_dir_bytes = MAX_ICS_STREAM_BYTES;
            let mut a2b: Vec<Segment> = Vec::new();
            let mut b2a: Vec<Segment> = Vec::new();
            let mut a2b_bytes = 0usize;
            let mut b2a_bytes = 0usize;
            let mut collection_truncated = false;
            for (i, &pkt_idx_u32) in pkt_list.iter().enumerate() {
                if (i & 0x3f) == 0 && self.is_cancelled() {
                    self.mark_cancelled();
                    break;
                }
                let pkt_idx = pkt_idx_u32 as usize;
                let Some(rec) = index.packets.get(pkt_idx) else {
                    continue;
                };
                let raw = match index.read_packet_bytes_from(&mut self.file, pkt_idx) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                let normalized = index.normalize_btsnoop_bytes(pkt_idx, rec, &raw);
                let mut parsed = parse_packet(normalized.as_ref(), rec.link_type);
                if let Some((proto_num, full)) = index.reassembled_frags.get(&pkt_idx_u32) {
                    reparse_reassembled(&mut parsed, *proto_num, full);
                }
                if parsed.transport != Some(TransportProto::Tcp) {
                    continue;
                }
                let payload: &[u8] =
                    if let Some((_, full)) = index.reassembled_frags.get(&pkt_idx_u32) {
                        let start = parsed.l4_payload_offset.min(full.len());
                        let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
                        &full[start..end]
                    } else {
                        parsed.l4_payload(normalized.as_ref())
                    };
                if payload.is_empty() {
                    continue;
                }
                let seq = parsed.tcp_seq.unwrap_or(0);
                let (segs, dir_bytes) = if index.packet_is_b2a_fast(pkt_idx) {
                    (&mut b2a, &mut b2a_bytes)
                } else {
                    (&mut a2b, &mut a2b_bytes)
                };
                if segs.len() >= MAX_REASM_SEGMENTS_PER_DIR || *dir_bytes >= max_dir_bytes {
                    collection_truncated = true;
                } else if (*dir_bytes).saturating_add(payload.len()) > max_dir_bytes {
                    *dir_bytes = max_dir_bytes;
                    collection_truncated = true;
                } else {
                    *dir_bytes = (*dir_bytes).saturating_add(payload.len());
                    segs.push(Segment {
                        seq,
                        arrival_idx: i,
                        frame_number: pkt_idx_u32.saturating_add(1),
                        ts_rel_us: rec.ts_rel_us,
                        payload: payload.to_vec(),
                    });
                }
                let a2b_full =
                    a2b.len() >= MAX_REASM_SEGMENTS_PER_DIR || a2b_bytes >= max_dir_bytes;
                let b2a_full =
                    b2a.len() >= MAX_REASM_SEGMENTS_PER_DIR || b2a_bytes >= max_dir_bytes;
                if a2b_full && b2a_full {
                    if i + 1 < pkt_list.len() {
                        collection_truncated = true;
                    }
                    break;
                }
            }
            if collection_truncated {
                self.scan_truncated = true;
                self.push_note(format!(
                    "流 {} 收集的 TCP 分段超过单方向上限，已截断。",
                    stream.id
                ));
            }
            if self.stopped {
                break;
            }
            for (is_b2a, segs) in [(false, a2b), (true, b2a)] {
                if self.stopped {
                    break;
                }
                if self.is_cancelled() {
                    self.mark_cancelled();
                    break;
                }
                if segs.is_empty() {
                    continue;
                }
                let frame_number = segs[0].frame_number;
                let ts_rel_us = segs[0].ts_rel_us;
                let reassembled = reassemble_direction_spans(segs);
                if reassembled.truncated {
                    self.scan_truncated = true;
                    self.push_note(format!(
                        "流 {} 方向 {} 重组超过单流上限或存在缺段，已截断。",
                        stream.id,
                        if is_b2a { "B->A" } else { "A->B" }
                    ));
                }
                let buf = reassembled.data;
                if buf.is_empty() {
                    continue;
                }
                let remaining = MAX_ICS_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                let capped = buf.len() > remaining;
                let slice_len = buf.len().min(remaining);
                if capped {
                    self.scan_truncated = true;
                }
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(slice_len);
                if slice_len > 0 {
                    let (src_ip, dst_ip, src_port, dst_port) = if is_b2a {
                        (
                            stream.dst_ip.to_string(),
                            stream.src_ip.to_string(),
                            stream.dst_port,
                            stream.src_port,
                        )
                    } else {
                        (
                            stream.src_ip.to_string(),
                            stream.dst_ip.to_string(),
                            stream.src_port,
                            stream.dst_port,
                        )
                    };
                    let modbus_is_request = modbus_direction_is_request(src_port, dst_port, is_b2a);
                    let parsed_stream =
                        parse_protocol_stream(protocol, &buf[..slice_len], modbus_is_request);
                    if parsed_stream.truncated {
                        self.scan_truncated = true;
                    }
                    for frame in parsed_stream.frames {
                        let (frame_number, ts_rel_us) = span_for_offset(
                            &reassembled.spans,
                            frame.stream_offset,
                            frame_number,
                            ts_rel_us,
                        );
                        let meta = EventMeta {
                            frame_number,
                            stream_id: Some(stream.id),
                            ts_rel_us,
                            protocol,
                            src_ip: &src_ip,
                            dst_ip: &dst_ip,
                            src_port,
                            dst_port,
                        };
                        self.record_frame(&meta, frame);
                    }
                }
                if capped {
                    self.note_global_cap();
                    break;
                }
            }
        }
        if self.is_cancelled() {
            self.mark_cancelled();
        }
    }

    fn note_global_cap(&mut self) {
        self.scan_truncated = true;
        if !self
            .notes
            .iter()
            .any(|n| n.contains("全局 ICS 扫描字节上限"))
        {
            self.push_note("全局 ICS 扫描字节上限已达，后续内容未扫描。".to_string());
        }
        self.stopped = true;
    }

    fn scan_packets(&mut self, index: &CaptureIndex) {
        if self.is_cancelled() {
            self.mark_cancelled();
            return;
        }
        for (idx, rec) in index.packets.iter().enumerate() {
            if self.stopped {
                break;
            }
            if (idx & 0xff) == 0 && self.is_cancelled() {
                self.mark_cancelled();
                break;
            }
            let is_udp = rec.proto_flags & proto::UDP != 0;
            let is_tcp_nonstream = rec.proto_flags & proto::TCP != 0 && rec.stream_id == NO_STREAM;
            if !is_udp && !is_tcp_nonstream {
                continue;
            }
            if self.total_scan_bytes >= MAX_ICS_TOTAL_SCAN_BYTES {
                self.note_global_cap();
                break;
            }
            let raw = match index.read_packet_bytes_from(&mut self.file, idx) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            let normalized = index.normalize_btsnoop_bytes(idx, rec, &raw);
            let mut parsed = parse_packet(normalized.as_ref(), rec.link_type);
            if let Some((proto_num, full)) = index.reassembled_frags.get(&(idx as u32)) {
                reparse_reassembled(&mut parsed, *proto_num, full);
            }
            let payload: &[u8] = if let Some((_, full)) = index.reassembled_frags.get(&(idx as u32))
            {
                let start = parsed.l4_payload_offset.min(full.len());
                let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
                &full[start..end]
            } else {
                parsed.l4_payload(normalized.as_ref())
            };
            let src_port = parsed.src_port.unwrap_or(0);
            let dst_port = parsed.dst_port.unwrap_or(0);
            let protocol = match parsed.transport {
                Some(TransportProto::Udp) => protocol_for_udp_ports(src_port, dst_port),
                Some(TransportProto::Tcp) => protocol_for_tcp_ports(src_port, dst_port),
                _ => None,
            };
            let Some(protocol) = protocol else {
                // Non-ICS traffic must not consume the global ICS scan budget.
                continue;
            };
            if payload.is_empty() {
                let remaining = MAX_ICS_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                if remaining == 0 {
                    self.scan_truncated = true;
                    self.note_global_cap();
                    break;
                }
                // Charge a minimal unit for zero-payload matched packets so
                // floods of empty ACK/UDP packets are bounded by the budget.
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(1);
                continue;
            }
            let remaining = MAX_ICS_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
            let capped = payload.len() > remaining;
            let slice_len = payload.len().min(remaining);
            if capped {
                self.scan_truncated = true;
            }
            self.total_scan_bytes = self.total_scan_bytes.saturating_add(slice_len);
            if slice_len > 0 {
                let is_enip_implicit_io = protocol == IcsProtocol::EtherNetIp
                    && parsed.transport == Some(TransportProto::Udp)
                    && (src_port == 2222 || dst_port == 2222);
                let frames = if is_enip_implicit_io {
                    parsers::parse_enip_implicit_io_stream(&payload[..slice_len])
                } else {
                    let modbus_is_request = modbus_direction_is_request(
                        src_port,
                        dst_port,
                        index.packet_is_b2a_fast(idx),
                    );
                    let parsed_stream =
                        parse_protocol_stream(protocol, &payload[..slice_len], modbus_is_request);
                    if parsed_stream.truncated {
                        self.scan_truncated = true;
                    }
                    parsed_stream.frames
                };
                let src_ip = parsed.src_ip.map(|ip| ip.to_string()).unwrap_or_default();
                let dst_ip = parsed.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
                let meta = EventMeta {
                    frame_number: (idx as u32).saturating_add(1),
                    stream_id: if rec.stream_id == NO_STREAM {
                        None
                    } else {
                        Some(rec.stream_id)
                    },
                    ts_rel_us: rec.ts_rel_us,
                    protocol,
                    src_ip: &src_ip,
                    dst_ip: &dst_ip,
                    src_port,
                    dst_port,
                };
                for frame in frames {
                    self.record_frame(&meta, frame);
                }
            }
            if capped {
                self.note_global_cap();
                break;
            }
        }
        if self.is_cancelled() {
            self.mark_cancelled();
        }
    }

    fn record_frame(&mut self, meta: &EventMeta<'_>, frame: ParsedIcsFrame) {
        self.total_events = self.total_events.saturating_add(1);
        let ParsedIcsFrame {
            protocol: proto,
            operation,
            function_code,
            unit_or_addr,
            detail,
            is_control_or_write,
            anomaly,
            addr_u16: _,
            modbus_start_addr,
            modbus_exception_resp,
            stream_offset: _,
        } = frame;
        let stats = self.proto_stats.entry(proto).or_default();
        stats.event_count = stats.event_count.saturating_add(1);
        if is_control_or_write {
            stats.write_or_control_count = stats.write_or_control_count.saturating_add(1);
        }
        let role_src = role_for_side(meta.src_port, meta.dst_port);
        let role_dst = role_for_side(meta.dst_port, meta.src_port);
        self.touch_device(
            meta.src_ip,
            proto,
            meta.src_port,
            role_src,
            is_control_or_write,
            false,
        );
        if meta.dst_ip != meta.src_ip {
            self.touch_device(
                meta.dst_ip,
                proto,
                meta.dst_port,
                role_dst,
                is_control_or_write,
                false,
            );
        }
        if self.events.len() < MAX_ICS_EVENTS {
            self.events.push(IcsEvent {
                frame_number: meta.frame_number,
                stream_id: meta.stream_id,
                ts_rel_us: meta.ts_rel_us,
                protocol: proto,
                src_ip: meta.src_ip.to_string(),
                dst_ip: meta.dst_ip.to_string(),
                src_port: meta.src_port,
                dst_port: meta.dst_port,
                operation,
                function_code,
                unit_or_addr,
                detail,
                is_control_or_write,
            });
        } else {
            self.events_truncated = true;
        }
        if proto == IcsProtocol::ModbusTcp {
            if modbus_exception_resp {
                self.track_modbus_exception(meta);
            }
            if let Some(addr) = modbus_start_addr {
                self.track_modbus_scan(meta, addr);
            }
        }
        if let Some(anomaly) = anomaly {
            self.record_anomaly(meta, anomaly, 1);
        }
    }
}

#[derive(Clone, Debug)]
struct Segment {
    seq: u32,
    arrival_idx: usize,
    frame_number: u32,
    ts_rel_us: i64,
    payload: Vec<u8>,
}

struct SegmentSpan {
    start: usize,
    end: usize,
    frame_number: u32,
    ts_rel_us: i64,
}

struct ReassembledStream {
    data: Vec<u8>,
    truncated: bool,
    spans: Vec<SegmentSpan>,
}

fn span_for_offset(
    spans: &[SegmentSpan],
    offset: usize,
    fallback_frame: u32,
    fallback_ts: i64,
) -> (u32, i64) {
    spans
        .iter()
        .find(|span| offset >= span.start && offset < span.end)
        .or_else(|| spans.iter().rev().find(|span| span.start <= offset))
        .map(|span| (span.frame_number, span.ts_rel_us))
        .unwrap_or((fallback_frame, fallback_ts))
}

fn reassemble_direction_spans(mut segs: Vec<Segment>) -> ReassembledStream {
    if segs.is_empty() {
        return ReassembledStream {
            data: Vec::new(),
            truncated: false,
            spans: Vec::new(),
        };
    }
    let window = (MAX_ICS_STREAM_BYTES as u32)
        .saturating_mul(4)
        .max(1_048_576);
    let anchor = segs[0].seq;
    let mut truncated = false;
    let before = segs.len();
    segs.retain(|s| {
        let rel = s.seq.wrapping_sub(anchor) as i32;
        rel != i32::MIN && rel.unsigned_abs() <= window
    });
    if segs.len() < before {
        truncated = true;
    }
    if segs.is_empty() {
        return ReassembledStream {
            data: Vec::new(),
            truncated,
            spans: Vec::new(),
        };
    }
    let min_rel = segs
        .iter()
        .map(|s| s.seq.wrapping_sub(anchor) as i32)
        .min()
        .unwrap_or(0);
    let base = anchor.wrapping_add(min_rel as u32);
    segs.sort_by(|a, b| {
        let ra = a.seq.wrapping_sub(base) as i32;
        let rb = b.seq.wrapping_sub(base) as i32;
        ra.cmp(&rb).then_with(|| a.arrival_idx.cmp(&b.arrival_idx))
    });
    let mut out = Vec::new();
    let mut spans = Vec::new();
    for seg in segs {
        let rel = seg.seq.wrapping_sub(base) as i32;
        if rel < 0 {
            continue;
        }
        let offset = rel as usize;
        if offset >= MAX_ICS_STREAM_BYTES {
            truncated = true;
            break;
        }
        if offset > out.len() {
            // Missing TCP segment: do not zero-fill and glue unrelated bytes
            // together. Mark truncation and stop at the gap.
            truncated = true;
            break;
        }
        let skip = out.len().saturating_sub(offset);
        if skip >= seg.payload.len() {
            continue;
        }
        let src = &seg.payload[skip..];
        let room = MAX_ICS_STREAM_BYTES.saturating_sub(out.len());
        let start = out.len();
        if src.len() > room {
            if room > 0 {
                out.extend_from_slice(&src[..room]);
                spans.push(SegmentSpan {
                    start,
                    end: out.len(),
                    frame_number: seg.frame_number,
                    ts_rel_us: seg.ts_rel_us,
                });
            }
            truncated = true;
            break;
        }
        out.extend_from_slice(src);
        if out.len() > start {
            spans.push(SegmentSpan {
                start,
                end: out.len(),
                frame_number: seg.frame_number,
                ts_rel_us: seg.ts_rel_us,
            });
        }
    }
    ReassembledStream {
        data: out,
        truncated,
        spans,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn reassemble_direction(segs: Vec<Segment>) -> (Vec<u8>, bool) {
    let reassembled = reassemble_direction_spans(segs);
    (reassembled.data, reassembled.truncated)
}

fn parse_protocol_stream(
    protocol: IcsProtocol,
    data: &[u8],
    modbus_is_request: bool,
) -> parsers::ParsedIcsStream {
    match protocol {
        IcsProtocol::ModbusTcp => parsers::parse_modbus_tcp_stream_checked(data, modbus_is_request),
        IcsProtocol::S7comm => parsers::parse_s7comm_stream_checked(data),
        IcsProtocol::Iec104 => parsers::parse_iec104_stream_checked(data),
        IcsProtocol::Dnp3 => parsers::parse_dnp3_stream_checked(data),
        IcsProtocol::EtherNetIp => parsers::parse_enip_stream_checked(data),
        IcsProtocol::BacnetIp => parsers::parse_bacnet_ip_stream_checked(data),
        IcsProtocol::OpcUa => parsers::parse_opcua_stream_checked(data),
    }
}

fn modbus_direction_is_request(src_port: u16, dst_port: u16, is_b2a: bool) -> bool {
    if dst_port == 502 && src_port != 502 {
        true
    } else if src_port == 502 && dst_port != 502 {
        false
    } else {
        !is_b2a
    }
}

fn protocol_for_tcp_ports(a: u16, b: u16) -> Option<IcsProtocol> {
    for port in [a, b] {
        match port {
            502 => return Some(IcsProtocol::ModbusTcp),
            102 => return Some(IcsProtocol::S7comm),
            2404 => return Some(IcsProtocol::Iec104),
            20000 => return Some(IcsProtocol::Dnp3),
            44818 => return Some(IcsProtocol::EtherNetIp),
            4840 => return Some(IcsProtocol::OpcUa),
            _ => {}
        }
    }
    None
}

fn protocol_for_udp_ports(a: u16, b: u16) -> Option<IcsProtocol> {
    for port in [a, b] {
        match port {
            20000 => return Some(IcsProtocol::Dnp3),
            2222 | 44818 => return Some(IcsProtocol::EtherNetIp),
            47808 => return Some(IcsProtocol::BacnetIp),
            _ => {}
        }
    }
    None
}

fn is_known_ics_port(port: u16) -> bool {
    matches!(port, 102 | 502 | 2404 | 4840 | 2222 | 20000 | 44818 | 47808)
}

fn role_for_side(own_port: u16, peer_port: u16) -> &'static str {
    if is_known_ics_port(own_port) {
        "ICS 服务端"
    } else if is_known_ics_port(peer_port) {
        "ICS 控制器"
    } else {
        "ICS 节点"
    }
}

impl<'a> Analyzer<'a> {
    fn touch_device(
        &mut self,
        ip: &str,
        protocol: IcsProtocol,
        port: u16,
        role: &str,
        is_write: bool,
        is_anomaly: bool,
    ) {
        if ip.is_empty() {
            return;
        }
        let idx = if let Some(&i) = self.device_index.get(ip) {
            i
        } else {
            if self.devices.len() >= MAX_ICS_DEVICES {
                self.devices_truncated = true;
                return;
            }
            let i = self.devices.len();
            self.devices.push(DeviceAccum {
                ip: ip.to_string(),
                protocols: Vec::new(),
                role: role.to_string(),
                ports: Vec::new(),
                event_count: 0,
                write_or_control_count: 0,
                anomaly_count: 0,
            });
            self.device_index.insert(ip.to_string(), i);
            i
        };
        let dev = &mut self.devices[idx];
        if is_anomaly {
            dev.anomaly_count = dev.anomaly_count.saturating_add(1);
        } else {
            dev.event_count = dev.event_count.saturating_add(1);
            if is_write {
                dev.write_or_control_count = dev.write_or_control_count.saturating_add(1);
            }
        }
        if !dev.protocols.contains(&protocol) {
            dev.protocols.push(protocol);
            dev.protocols.sort();
        }
        if port != 0 && !dev.ports.contains(&port) {
            dev.ports.push(port);
            dev.ports.sort_unstable();
        }
        if dev.role != "ICS 服务端"
            && (dev.role.is_empty() || dev.role == "ICS 节点" || role == "ICS 服务端")
        {
            dev.role = role.to_string();
        }
    }

    fn track_modbus_exception(&mut self, meta: &EventMeta<'_>) {
        let reached = {
            let can_add = self.modbus_exc_flow_count < MAX_ICS_TRACKED_FLOWS;
            if let Some(inner) = self.modbus_exc_track.get_mut(meta.src_ip) {
                if let Some(track) = inner.get_mut(meta.dst_ip) {
                    bump_modbus_exc_track(track)
                } else if can_add {
                    let mut track = ModbusExcTrack {
                        count: 0,
                        emitted: false,
                    };
                    let reached = bump_modbus_exc_track(&mut track);
                    inner.insert(meta.dst_ip.to_string(), track);
                    self.modbus_exc_flow_count += 1;
                    reached
                } else {
                    None
                }
            } else if can_add {
                let mut track = ModbusExcTrack {
                    count: 0,
                    emitted: false,
                };
                let reached = bump_modbus_exc_track(&mut track);
                let mut inner = HashMap::new();
                inner.insert(meta.dst_ip.to_string(), track);
                self.modbus_exc_track.insert(meta.src_ip.to_string(), inner);
                self.modbus_exc_flow_count += 1;
                reached
            } else {
                None
            }
        };
        if let Some(count) = reached {
            let anomaly = ParsedAnomaly {
                severity: Severity::Medium,
                rule_id: "ICS-MODBUS-EXC-BURST",
                title: "Modbus 同源异常响应爆发".to_string(),
                detail: format!(
                    "源 {} -> {} 累计返回 {} 次 Modbus 异常响应",
                    meta.src_ip, meta.dst_ip, count
                ),
                attack_tactic: "Discovery",
                attack_technique: "T0846",
            };
            self.record_anomaly(meta, anomaly, count);
        }
    }

    fn track_modbus_scan(&mut self, meta: &EventMeta<'_>, addr: u16) {
        let reached = if let Some(track) = self.modbus_scan_track.get_mut(meta.src_ip) {
            bump_modbus_scan_track(track, addr)
        } else if self.modbus_scan_track.len() < MAX_ICS_TRACKED_FLOWS {
            let mut track = ModbusScanTrack {
                addrs: HashSet::new(),
                emitted: false,
            };
            let reached = bump_modbus_scan_track(&mut track, addr);
            self.modbus_scan_track
                .insert(meta.src_ip.to_string(), track);
            reached
        } else {
            None
        };
        if let Some(count) = reached {
            let anomaly = ParsedAnomaly {
                severity: Severity::Medium,
                rule_id: "ICS-MODBUS-ADDR-SCAN",
                title: "Modbus 同源地址扫描".to_string(),
                detail: format!(
                    "源 {} 访问了 {} 个不重复的 Modbus 起始地址",
                    meta.src_ip, count
                ),
                attack_tactic: "Discovery",
                attack_technique: "T0840",
            };
            self.record_anomaly(meta, anomaly, count.min(u32::MAX as usize) as u32);
        }
    }

    fn record_anomaly(&mut self, meta: &EventMeta<'_>, anomaly: ParsedAnomaly, count: u32) {
        self.total_anomalies = self.total_anomalies.saturating_add(1);
        let stats = self.proto_stats.entry(meta.protocol).or_default();
        stats.anomaly_count = stats.anomaly_count.saturating_add(1);
        let role_src = role_for_side(meta.src_port, meta.dst_port);
        let role_dst = role_for_side(meta.dst_port, meta.src_port);
        self.touch_device(
            meta.src_ip,
            meta.protocol,
            meta.src_port,
            role_src,
            false,
            true,
        );
        if meta.dst_ip != meta.src_ip {
            self.touch_device(
                meta.dst_ip,
                meta.protocol,
                meta.dst_port,
                role_dst,
                false,
                true,
            );
        }
        if self.anomalies.len() < MAX_ICS_ANOMALIES {
            self.anomalies.push(IcsAnomaly {
                protocol: meta.protocol,
                severity: anomaly.severity,
                rule_id: anomaly.rule_id.to_string(),
                title: anomaly.title,
                detail: anomaly.detail,
                src_ip: meta.src_ip.to_string(),
                dst_ip: meta.dst_ip.to_string(),
                dst_port: meta.dst_port,
                frame_number: meta.frame_number,
                stream_id: meta.stream_id,
                count,
                attack_tactic: anomaly.attack_tactic.to_string(),
                attack_technique: anomaly.attack_technique.to_string(),
            });
        } else {
            self.anomalies_truncated = true;
        }
    }

    fn finish(self) -> IcsReport {
        let Analyzer {
            events,
            anomalies,
            total_events,
            total_anomalies,
            events_truncated,
            anomalies_truncated,
            devices_truncated,
            scan_truncated,
            devices,
            proto_stats,
            notes,
            ..
        } = self;
        let mut device_rows: Vec<IcsDevice> = devices
            .into_iter()
            .map(|d| IcsDevice {
                ip: d.ip,
                protocols: d.protocols,
                role: d.role,
                ports: d.ports,
                event_count: d.event_count,
                write_or_control_count: d.write_or_control_count,
                anomaly_count: d.anomaly_count,
            })
            .collect();
        device_rows.sort_by(|a, b| {
            b.event_count
                .cmp(&a.event_count)
                .then_with(|| b.anomaly_count.cmp(&a.anomaly_count))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        let mut protocol_summaries = Vec::new();
        for protocol in ALL_PROTOCOLS {
            if let Some(stats) = proto_stats.get(&protocol) {
                protocol_summaries.push(IcsProtocolSummary {
                    protocol,
                    event_count: stats.event_count,
                    write_or_control_count: stats.write_or_control_count,
                    anomaly_count: stats.anomaly_count,
                });
            }
        }
        IcsReport {
            total_events,
            total_anomalies,
            events_truncated,
            anomalies_truncated,
            devices_truncated,
            scan_truncated,
            protocol_summaries,
            devices: device_rows,
            events,
            anomalies,
            notes,
        }
    }
}
