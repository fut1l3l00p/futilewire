//! Automotive / IoV protocol forensics: CAN / CAN-FD, DBC signal waveforms,
//! ISO-TP + UDS + OBD-II, DoIP, SOME/IP(+SD) and SAE J1939.
//!
//! All scans use read-only packet access, bounded reassembly and hard caps on
//! stored events, anomalies, CAN IDs, DBC series, ISO-TP channels, J1939
//! sessions and total scanned bytes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::dbc::{DbcDatabase, DbcSignal, decode_can_signals_with};
use crate::error::CoreError;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, linktype, proto};
use crate::protocols::{CanFrameInfo, parse_packet, reparse_reassembled};
use crate::web_audit::Severity;

mod parsers;
#[cfg(test)]
mod tests;

pub use self::parsers::probe_iov_packet;
use self::parsers::{
    IsoTpOutcome, IsoTpReassembler, J1939Tracker, ParsedAnomaly, ParsedIovFrame,
    is_common_non_someip_port, parse_can_diagnostic_pdu, parse_doip_datagram, parse_doip_header,
    parse_doip_stream_checked, parse_j1939_header, parse_someip_heuristic,
    parse_someip_stream_checked, someip_heuristic_matches, someip_prefix_matches,
};

/// Maximum stored IoV events.
pub const MAX_IOV_EVENTS: usize = 2_000;
/// Maximum stored IoV anomalies.
pub const MAX_IOV_ANOMALIES: usize = 512;
/// Maximum tracked distinct CAN identifiers.
pub const MAX_IOV_CAN_IDS: usize = 2_048;
/// Maximum retained timestamps per CAN identifier for interval statistics.
pub const MAX_IOV_CAN_TIMESTAMPS_PER_ID: usize = 512;
/// Maximum DBC signal series retained.
pub const MAX_IOV_DBC_SERIES: usize = 64;
/// Maximum points retained per DBC signal series.
pub const MAX_IOV_DBC_POINTS_PER_SERIES: usize = 256;
/// Maximum concurrent ISO-TP reassembly channels.
pub const MAX_IOV_ISOTP_CHANNELS: usize = 512;
/// Maximum reassembled ISO-TP PDU size.
pub const MAX_IOV_ISOTP_PDU_BYTES: usize = 64 * 1024;
/// Maximum concurrent J1939 transport-protocol sessions.
pub const MAX_IOV_J1939_SESSIONS: usize = 512;
/// Maximum reassembled bytes scanned per TCP direction.
pub const MAX_IOV_TCP_STREAM_BYTES: usize = 256 * 1024;
/// Maximum total payload bytes scanned across the capture.
pub const MAX_IOV_TOTAL_SCAN_BYTES: usize = 32 * 1024 * 1024;
/// Maximum payload bytes inspected by the non-automotive-port SOME/IP heuristic.
const MAX_IOV_HEURISTIC_SCAN_BYTES: usize = 256 * 1024;

const MAX_REASM_SEGMENTS_PER_DIR: usize = 4_096;
const MAX_SEC_ACCESS_TRACKED: usize = 1_024;
const MAX_DOIP_REJECT_TRACKED: usize = 512;
const MAX_IOV_NOTES: usize = 64;

/// Supported automotive / IoV protocol families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IovProtocol {
    Can,
    CanFd,
    IsoTp,
    Uds,
    ObdIi,
    DoIp,
    SomeIp,
    SomeIpSd,
    J1939,
}

impl IovProtocol {
    /// Human-readable protocol label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Can => "CAN 2.0",
            Self::CanFd => "CAN-FD",
            Self::IsoTp => "ISO-TP (ISO 15765-2)",
            Self::Uds => "UDS (ISO 14229)",
            Self::ObdIi => "OBD-II (SAE J1979)",
            Self::DoIp => "DoIP (ISO 13400)",
            Self::SomeIp => "SOME/IP",
            Self::SomeIpSd => "SOME/IP-SD",
            Self::J1939 => "SAE J1939",
        }
    }

    /// Stable short identifier for JSON / CLI summaries.
    pub fn short_name(self) -> &'static str {
        match self {
            Self::Can => "can",
            Self::CanFd => "canfd",
            Self::IsoTp => "isotp",
            Self::Uds => "uds",
            Self::ObdIi => "obd2",
            Self::DoIp => "doip",
            Self::SomeIp => "someip",
            Self::SomeIpSd => "someipsd",
            Self::J1939 => "j1939",
        }
    }
}

const ALL_PROTOCOLS: [IovProtocol; 9] = [
    IovProtocol::Can,
    IovProtocol::CanFd,
    IovProtocol::IsoTp,
    IovProtocol::Uds,
    IovProtocol::ObdIi,
    IovProtocol::DoIp,
    IovProtocol::SomeIp,
    IovProtocol::SomeIpSd,
    IovProtocol::J1939,
];

/// Per-CAN-ID aggregate statistics.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanIdSummary {
    pub can_id: u32,
    pub is_extended: bool,
    pub is_fd: bool,
    pub frame_count: u64,
    pub min_dlc: u8,
    pub max_dlc: u8,
    pub median_interval_ms: Option<f64>,
    pub min_interval_ms: Option<f64>,
    pub max_interval_ms: Option<f64>,
    pub dbc_message: Option<String>,
    pub first_frame: u32,
    pub last_frame: u32,
}

/// One DBC physical signal sample.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbcSignalPoint {
    pub t_sec: f32,
    pub value: f64,
    pub frame_number: u32,
}

/// Sampled waveform of one DBC signal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbcSignalSeries {
    pub can_id: u32,
    pub is_extended: bool,
    pub message_name: String,
    pub signal_name: String,
    pub unit: String,
    pub min_value: f64,
    pub max_value: f64,
    pub last_value: f64,
    pub sample_count: u64,
    pub truncated: bool,
    pub points: Vec<DbcSignalPoint>,
}

/// One decoded automotive / IoV protocol event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IovEvent {
    pub frame_number: u32,
    pub stream_id: Option<u32>,
    pub ts_rel_us: i64,
    pub protocol: IovProtocol,
    pub source: String,
    pub target: String,
    pub operation: String,
    pub service_or_pgn: Option<u32>,
    pub detail: String,
    pub is_sensitive: bool,
}

/// One automotive anomaly with ATT&CK for ICS mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IovAnomaly {
    pub protocol: IovProtocol,
    pub severity: Severity,
    pub rule_id: String,
    pub title: String,
    pub detail: String,
    pub source: String,
    pub target: String,
    pub frame_number: u32,
    pub stream_id: Option<u32>,
    pub count: u32,
    pub attack_tactic: String,
    pub attack_technique: String,
}

/// Aggregated per-protocol statistics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IovProtocolSummary {
    pub protocol: IovProtocol,
    pub event_count: u64,
    pub sensitive_count: u64,
    pub anomaly_count: u64,
}

/// Complete automotive / IoV analysis report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IovReport {
    pub total_can_frames: u64,
    pub total_can_fd_frames: u64,
    pub total_events: u64,
    pub total_anomalies: u64,
    pub dbc_loaded: bool,
    pub dbc_message_count: usize,
    pub dbc_signal_count: usize,
    pub events_truncated: bool,
    pub anomalies_truncated: bool,
    pub can_ids_truncated: bool,
    pub dbc_series_truncated: bool,
    pub scan_truncated: bool,
    pub protocol_summaries: Vec<IovProtocolSummary>,
    pub can_ids: Vec<CanIdSummary>,
    pub dbc_series: Vec<DbcSignalSeries>,
    pub events: Vec<IovEvent>,
    pub anomalies: Vec<IovAnomaly>,
    pub notes: Vec<String>,
}

/// Lightweight per-packet IoV probe result used by the display filter engine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketIovMatch {
    pub is_can: bool,
    pub can_id: Option<u32>,
    pub can_extended: bool,
    pub can_fd: bool,
    pub uds_sid: Option<u8>,
    pub is_obd: bool,
    pub doip_type: Option<u16>,
    pub someip_service: Option<u16>,
    pub j1939_pgn: Option<u32>,
}

#[derive(Default)]
struct ProtoAccum {
    event_count: u64,
    sensitive_count: u64,
    anomaly_count: u64,
}

struct CanIdAccum {
    is_fd: bool,
    frame_count: u64,
    min_dlc: u8,
    max_dlc: u8,
    timestamps: VecDeque<i64>,
    dbc_message: Option<String>,
    first_frame: u32,
    last_frame: u32,
}

struct SecAccessTrack {
    req_count: u32,
    nrc_count: u32,
    emitted: bool,
}

struct DoipRejectTrack {
    count: u32,
    emitted: bool,
}

struct FrameMeta<'a> {
    frame_number: u32,
    stream_id: Option<u32>,
    ts_rel_us: i64,
    source: &'a str,
    target: &'a str,
    track_key: &'a str,
}

struct Analyzer<'a> {
    file: File,
    cancel: Option<&'a AtomicBool>,
    dbc: Option<&'a DbcDatabase>,
    cancel_noted: bool,
    stopped: bool,
    total_scan_bytes: usize,
    total_events: u64,
    total_anomalies: u64,
    events: Vec<IovEvent>,
    anomalies: Vec<IovAnomaly>,
    events_truncated: bool,
    anomalies_truncated: bool,
    can_ids_truncated: bool,
    dbc_series_truncated: bool,
    scan_truncated: bool,
    total_can_frames: u64,
    total_can_fd_frames: u64,
    can_ids: BTreeMap<(u32, bool), CanIdAccum>,
    dbc_series: Vec<DbcSignalSeries>,
    dbc_series_index: HashMap<(u32, bool), HashMap<String, usize>>,
    iso_tp: IsoTpReassembler,
    j1939: J1939Tracker,
    proto_stats: BTreeMap<IovProtocol, ProtoAccum>,
    sec_access_track: HashMap<String, SecAccessTrack>,
    doip_reject_track: HashMap<String, DoipRejectTrack>,
    notes: Vec<String>,
    notes_suppressed: usize,
}

/// Analyze automotive / IoV traffic in a capture index without cancellation.
pub fn analyze_iov(
    index: &CaptureIndex,
    dbc: Option<&DbcDatabase>,
) -> Result<IovReport, CoreError> {
    analyze_iov_cancellable(index, dbc, None)
}

/// Analyze automotive / IoV traffic with an optional cooperative cancellation
/// flag.
///
/// If cancelled mid-scan, a partial report is returned with an explanatory
/// note rather than an error.
pub fn analyze_iov_cancellable(
    index: &CaptureIndex,
    dbc: Option<&DbcDatabase>,
    cancel: Option<&AtomicBool>,
) -> Result<IovReport, CoreError> {
    let file = index.open_verified_capture_file()?;
    let mut analyzer = Analyzer::new(file, dbc, cancel);
    analyzer.scan_streams(index);
    if !analyzer.stopped {
        analyzer.scan_packets(index);
    }
    Ok(analyzer.finish())
}

impl<'a> Analyzer<'a> {
    fn new(file: File, dbc: Option<&'a DbcDatabase>, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            file,
            cancel,
            dbc,
            cancel_noted: false,
            stopped: false,
            total_scan_bytes: 0,
            total_events: 0,
            total_anomalies: 0,
            events: Vec::new(),
            anomalies: Vec::new(),
            events_truncated: false,
            anomalies_truncated: false,
            can_ids_truncated: false,
            dbc_series_truncated: false,
            scan_truncated: false,
            total_can_frames: 0,
            total_can_fd_frames: 0,
            can_ids: BTreeMap::new(),
            dbc_series: Vec::new(),
            dbc_series_index: HashMap::new(),
            iso_tp: IsoTpReassembler::default(),
            j1939: J1939Tracker::default(),
            proto_stats: BTreeMap::new(),
            sec_access_track: HashMap::new(),
            doip_reject_track: HashMap::new(),
            notes: Vec::new(),
            notes_suppressed: 0,
        }
    }

    fn push_note(&mut self, note: String) {
        if self.notes.len() < MAX_IOV_NOTES.saturating_sub(1) {
            self.notes.push(note);
        } else {
            self.notes_suppressed = self.notes_suppressed.saturating_add(1);
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn mark_cancelled(&mut self) {
        if !self.cancel_noted {
            self.cancel_noted = true;
            self.push_note("扫描已取消，返回部分结果。".to_string());
        }
        self.stopped = true;
    }

    fn scan_streams(&mut self, index: &CaptureIndex) {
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
            let explicit_kind = if stream.src_port == 13400 || stream.dst_port == 13400 {
                Some(StreamKind::DoIp)
            } else if stream.src_port == 30490 || stream.dst_port == 30490 {
                Some(StreamKind::SomeIp)
            } else {
                None
            };
            let pkt_list = index.packets_for_stream(stream.id);
            if pkt_list.is_empty() {
                continue;
            }
            let (kind, strict_probe) = if let Some(kind) = explicit_kind {
                (kind, false)
            } else {
                let common_port = is_common_non_someip_port(stream.src_port)
                    || is_common_non_someip_port(stream.dst_port);
                match sniff_nonstandard_stream_kind(
                    &mut self.file,
                    index,
                    pkt_list,
                    common_port,
                    self.cancel,
                    &mut self.total_scan_bytes,
                    &mut self.scan_truncated,
                ) {
                    Some(kind) => (kind, true),
                    None => {
                        if self.is_cancelled() {
                            self.mark_cancelled();
                            break;
                        }
                        if self.total_scan_bytes >= MAX_IOV_TOTAL_SCAN_BYTES {
                            self.note_global_cap();
                            break;
                        }
                        continue;
                    }
                }
            };
            let max_dir_bytes = MAX_IOV_TCP_STREAM_BYTES.saturating_mul(2);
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
                let is_b2a_pkt = index.packet_is_b2a_fast(pkt_idx);
                let dir_full = if is_b2a_pkt {
                    b2a.len() >= MAX_REASM_SEGMENTS_PER_DIR || b2a_bytes >= max_dir_bytes
                } else {
                    a2b.len() >= MAX_REASM_SEGMENTS_PER_DIR || a2b_bytes >= max_dir_bytes
                };
                if dir_full {
                    collection_truncated = true;
                    let other_full = if is_b2a_pkt {
                        a2b.len() >= MAX_REASM_SEGMENTS_PER_DIR || a2b_bytes >= max_dir_bytes
                    } else {
                        b2a.len() >= MAX_REASM_SEGMENTS_PER_DIR || b2a_bytes >= max_dir_bytes
                    };
                    let unidirectional = if is_b2a_pkt {
                        stream.bytes_a2b == 0 && stream.bytes_b2a > 0
                    } else {
                        stream.bytes_b2a == 0 && stream.bytes_a2b > 0
                    };
                    if other_full || unidirectional {
                        break;
                    }
                    continue;
                }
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
                    let remaining = MAX_IOV_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                    if remaining == 0 {
                        self.scan_truncated = true;
                        self.note_global_cap();
                        break;
                    }
                    self.total_scan_bytes = self.total_scan_bytes.saturating_add(1);
                    continue;
                }
                let (segs, dir_bytes) = if is_b2a_pkt {
                    (&mut b2a, &mut b2a_bytes)
                } else {
                    (&mut a2b, &mut a2b_bytes)
                };
                if segs.len() >= MAX_REASM_SEGMENTS_PER_DIR {
                    collection_truncated = true;
                } else {
                    let room = max_dir_bytes.saturating_sub(*dir_bytes);
                    let take = payload.len().min(room);
                    if take > 0 {
                        segs.push(Segment {
                            seq: parsed.tcp_seq.unwrap_or(0),
                            arrival_idx: i,
                            frame_number: pkt_idx_u32.saturating_add(1),
                            ts_rel_us: rec.ts_rel_us,
                            payload: payload[..take].to_vec(),
                        });
                        *dir_bytes = (*dir_bytes).saturating_add(take);
                    }
                    if take < payload.len() {
                        collection_truncated = true;
                        *dir_bytes = max_dir_bytes;
                    }
                }
                let a2b_full =
                    a2b.len() >= MAX_REASM_SEGMENTS_PER_DIR || a2b_bytes >= max_dir_bytes;
                let b2a_full =
                    b2a.len() >= MAX_REASM_SEGMENTS_PER_DIR || b2a_bytes >= max_dir_bytes;
                if a2b_full && b2a_full {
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
                let remaining = MAX_IOV_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                let capped = buf.len() > remaining;
                let slice_len = buf.len().min(remaining);
                if capped {
                    self.scan_truncated = true;
                }
                // Charge reassembled bytes before strict probing so a failed probe
                // cannot bypass the global 32 MiB scan budget.
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(slice_len);
                if strict_probe {
                    let scanned = &buf[..slice_len];
                    let matched = !scanned.is_empty()
                        && match kind {
                            StreamKind::DoIp => doip_stream_probe_matches(scanned),
                            StreamKind::SomeIp => someip_heuristic_matches(scanned),
                        };
                    if !matched {
                        if capped {
                            self.note_global_cap();
                            break;
                        }
                        continue;
                    }
                }
                if slice_len > 0 {
                    let parsed_stream = match kind {
                        StreamKind::DoIp => parse_doip_stream_checked(&buf[..slice_len]),
                        StreamKind::SomeIp => parse_someip_stream_checked(&buf[..slice_len]),
                    };
                    if parsed_stream.truncated {
                        self.scan_truncated = true;
                    }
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
                    let source = format!("{src_ip}:{src_port}");
                    let target = format!("{dst_ip}:{dst_port}");
                    let track_key = format!("{source}->{target}");
                    for frame in parsed_stream.frames {
                        let (frame_number, ts_rel_us) = span_for_offset(
                            &reassembled.spans,
                            frame.stream_offset,
                            frame_number,
                            ts_rel_us,
                        );
                        let meta = FrameMeta {
                            frame_number,
                            stream_id: Some(stream.id),
                            ts_rel_us,
                            source: &source,
                            target: &target,
                            track_key: &track_key,
                        };
                        self.record_parsed(&meta, frame);
                    }
                }
                if capped {
                    self.note_global_cap();
                    break;
                }
            }
        }
    }

    fn note_global_cap(&mut self) {
        self.scan_truncated = true;
        if !self
            .notes
            .iter()
            .any(|n| n.contains("全局 IoV 扫描字节上限"))
        {
            self.push_note("全局 IoV 扫描字节上限已达，后续内容未扫描。".to_string());
        }
        self.stopped = true;
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dbc_signal(
        &mut self,
        can_id: u32,
        is_extended: bool,
        message_name: &str,
        t_sec: f32,
        frame_number: u32,
        sig: &DbcSignal,
        physical_value: f64,
    ) {
        if !physical_value.is_finite() {
            return;
        }
        let series_key = (can_id, is_extended);
        let existing = self
            .dbc_series_index
            .get(&series_key)
            .and_then(|m| m.get(sig.name.as_str()))
            .copied();
        let idx = if let Some(i) = existing {
            i
        } else {
            if self.dbc_series.len() >= MAX_IOV_DBC_SERIES {
                self.dbc_series_truncated = true;
                return;
            }
            let i = self.dbc_series.len();
            self.dbc_series.push(DbcSignalSeries {
                can_id,
                is_extended,
                message_name: message_name.to_string(),
                signal_name: sig.name.clone(),
                unit: sig.unit.clone(),
                min_value: physical_value,
                max_value: physical_value,
                last_value: physical_value,
                sample_count: 0,
                truncated: false,
                points: Vec::new(),
            });
            self.dbc_series_index
                .entry(series_key)
                .or_default()
                .insert(sig.name.clone(), i);
            i
        };
        let series = &mut self.dbc_series[idx];
        series.sample_count = series.sample_count.saturating_add(1);
        if physical_value < series.min_value {
            series.min_value = physical_value;
        }
        if physical_value > series.max_value {
            series.max_value = physical_value;
        }
        series.last_value = physical_value;
        if series.points.len() < MAX_IOV_DBC_POINTS_PER_SERIES {
            series.points.push(DbcSignalPoint {
                t_sec,
                value: physical_value,
                frame_number,
            });
        } else {
            series.truncated = true;
        }
    }
}

#[derive(Clone, Copy)]
enum StreamKind {
    DoIp,
    SomeIp,
}

fn is_doip_version_pair(version: u8, inverse: u8) -> bool {
    matches!(version, 0x02 | 0x03 | 0xFF) && inverse == !version
}

fn doip_stream_probe_matches(data: &[u8]) -> bool {
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < data.len() {
        if count >= 256 {
            return false;
        }
        let Some(hdr) = parse_doip_header(&data[offset..]) else {
            return false;
        };
        let total = 8usize.saturating_add(hdr.payload_len);
        let Some(end) = offset.checked_add(total) else {
            return false;
        };
        if end > data.len() {
            return false;
        }
        offset = end;
        count += 1;
    }
    count > 0
}

fn sniff_nonstandard_stream_kind(
    file: &mut File,
    index: &CaptureIndex,
    pkt_list: &[u32],
    common_port: bool,
    cancel: Option<&AtomicBool>,
    total_scan_bytes: &mut usize,
    scan_truncated: &mut bool,
) -> Option<StreamKind> {
    let mut prefix: Vec<u8> = Vec::with_capacity(16);
    let mut budget_exhausted = false;
    for &pkt_idx_u32 in pkt_list.iter().take(16) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return None;
        }
        let pkt_idx = pkt_idx_u32 as usize;
        let Some(rec) = index.packets.get(pkt_idx) else {
            continue;
        };
        let raw = match index.read_packet_bytes_from(file, pkt_idx) {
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
        let payload: &[u8] = if let Some((_, full)) = index.reassembled_frags.get(&pkt_idx_u32) {
            let start = parsed.l4_payload_offset.min(full.len());
            let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
            &full[start..end]
        } else {
            parsed.l4_payload(normalized.as_ref())
        };
        if payload.is_empty() {
            continue;
        }
        let remaining = MAX_IOV_TOTAL_SCAN_BYTES.saturating_sub(*total_scan_bytes);
        if remaining == 0 {
            *scan_truncated = true;
            budget_exhausted = true;
            break;
        }
        let inspected = payload.len().min(remaining);
        *total_scan_bytes = total_scan_bytes.saturating_add(inspected);
        if inspected < payload.len() {
            *scan_truncated = true;
            budget_exhausted = true;
        }
        let need = 16usize.saturating_sub(prefix.len());
        prefix.extend_from_slice(&payload[..inspected.min(need)]);
        if prefix.len() >= 16 || budget_exhausted {
            break;
        }
    }
    if budget_exhausted {
        return None;
    }
    if prefix.len() >= 2 && is_doip_version_pair(prefix[0], prefix[1]) {
        return Some(StreamKind::DoIp);
    }
    if !common_port && prefix.len() >= 16 && someip_prefix_matches(&prefix) {
        return Some(StreamKind::SomeIp);
    }
    None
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
    let window = (MAX_IOV_TCP_STREAM_BYTES as u32)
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
        if offset >= MAX_IOV_TCP_STREAM_BYTES {
            truncated = true;
            break;
        }
        if offset > out.len() {
            // Missing TCP segment: stop instead of zero-filling a fake stream.
            truncated = true;
            break;
        }
        let skip = out.len().saturating_sub(offset);
        if skip >= seg.payload.len() {
            continue;
        }
        let src = &seg.payload[skip..];
        let room = MAX_IOV_TCP_STREAM_BYTES.saturating_sub(out.len());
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

fn is_diag_can_id(can_id: u32, is_extended: bool) -> bool {
    if !is_extended {
        return (0x700..=0x7FF).contains(&can_id);
    }
    let pf = (can_id >> 16) & 0xFF;
    pf == 0xDA || pf == 0xDB
}

fn can_track_key(can_id: u32, is_extended: bool) -> String {
    if !is_extended && (0x7E0..=0x7EF).contains(&can_id) {
        let base = 0x7E0 + ((can_id - 0x7E0) % 8);
        format!("CAN diag 0x{base:03X}")
    } else {
        format!("CAN 0x{can_id:X}")
    }
}

impl<'a> Analyzer<'a> {
    fn scan_packets(&mut self, index: &CaptureIndex) {
        for (idx, rec) in index.packets.iter().enumerate() {
            if self.stopped {
                break;
            }
            if (idx & 0xff) == 0 && self.is_cancelled() {
                self.mark_cancelled();
                break;
            }
            if self.total_scan_bytes >= MAX_IOV_TOTAL_SCAN_BYTES {
                self.note_global_cap();
                break;
            }
            let is_udp = rec.proto_flags & proto::UDP != 0;
            let is_tcp = rec.proto_flags & proto::TCP != 0;
            if is_tcp && rec.stream_id != NO_STREAM {
                continue;
            }
            let can_candidate = matches!(
                rec.link_type,
                linktype::CAN_SOCKETCAN | linktype::LINUX_SLL | linktype::LINUX_SLL2
            ) || index.reassembled_frags.contains_key(&(idx as u32));
            if !is_udp && !is_tcp && !can_candidate {
                continue;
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
            let frame_number = (idx as u32).saturating_add(1);
            if let Some(can) = parsed.can.as_ref() {
                let frame_cost = can.data.len().max(8);
                if self.total_scan_bytes.saturating_add(frame_cost) > MAX_IOV_TOTAL_SCAN_BYTES {
                    self.scan_truncated = true;
                    self.note_global_cap();
                    break;
                }
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(frame_cost);
                self.handle_can(frame_number, rec.ts_rel_us, can);
                continue;
            }
            let is_udp = parsed.transport == Some(TransportProto::Udp);
            let is_tcp_nonstream =
                parsed.transport == Some(TransportProto::Tcp) && rec.stream_id == NO_STREAM;
            if !is_udp && !is_tcp_nonstream {
                continue;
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
            let on_13400 = src_port == 13400 || dst_port == 13400;
            let on_30490 = src_port == 30490 || dst_port == 30490;
            let common_port =
                is_common_non_someip_port(src_port) || is_common_non_someip_port(dst_port);
            if !on_13400 && !on_30490 && common_port {
                // Skip common non-IoV ports without touching the global scan
                // budget or allocating IP strings.
                continue;
            }
            if payload.is_empty() {
                let remaining = MAX_IOV_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                if remaining == 0 {
                    self.scan_truncated = true;
                    self.note_global_cap();
                    break;
                }
                // Bound floods of zero-payload packets with the global budget.
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(1);
                continue;
            }

            let (frames, capped) = if on_13400 || on_30490 {
                if self.total_scan_bytes >= MAX_IOV_TOTAL_SCAN_BYTES {
                    self.note_global_cap();
                    break;
                }
                let remaining = MAX_IOV_TOTAL_SCAN_BYTES.saturating_sub(self.total_scan_bytes);
                let capped = payload.len() > remaining;
                let slice_len = payload.len().min(remaining);
                if capped {
                    self.scan_truncated = true;
                }
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(slice_len);
                let data = &payload[..slice_len];
                let frames = if on_13400 {
                    if is_udp {
                        parse_doip_datagram(data)
                    } else {
                        let parsed_stream = parse_doip_stream_checked(data);
                        if parsed_stream.truncated {
                            self.scan_truncated = true;
                        }
                        parsed_stream.frames
                    }
                } else {
                    let parsed_stream = parse_someip_stream_checked(data);
                    if parsed_stream.truncated {
                        self.scan_truncated = true;
                    }
                    parsed_stream.frames
                };
                (frames, capped)
            } else {
                // Non-automotive ports: probe allocation-free first and only
                // charge the budget when the strict SOME/IP match succeeds.
                let scan_len = payload.len().min(MAX_IOV_HEURISTIC_SCAN_BYTES);
                if scan_len != payload.len() || !someip_heuristic_matches(payload) {
                    continue;
                }
                if self.total_scan_bytes.saturating_add(payload.len()) > MAX_IOV_TOTAL_SCAN_BYTES {
                    self.scan_truncated = true;
                    self.note_global_cap();
                    break;
                }
                self.total_scan_bytes = self.total_scan_bytes.saturating_add(payload.len());
                (parse_someip_heuristic(payload), false)
            };
            if frames.is_empty() {
                if capped {
                    self.note_global_cap();
                    break;
                }
                continue;
            }
            let src_ip = parsed.src_ip.map(|ip| ip.to_string()).unwrap_or_default();
            let dst_ip = parsed.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
            let source = format!("{src_ip}:{src_port}");
            let target = format!("{dst_ip}:{dst_port}");
            let track_key = format!("{source}->{target}");
            let stream_id = if rec.stream_id == NO_STREAM {
                None
            } else {
                Some(rec.stream_id)
            };
            let meta = FrameMeta {
                frame_number,
                stream_id,
                ts_rel_us: rec.ts_rel_us,
                source: &source,
                target: &target,
                track_key: &track_key,
            };
            for frame in frames {
                self.record_parsed(&meta, frame);
            }
            if capped {
                self.note_global_cap();
                break;
            }
        }
    }

    fn handle_can(&mut self, frame_number: u32, ts_rel_us: i64, info: &CanFrameInfo) {
        if info.is_rtr || info.is_err {
            return;
        }
        if info.is_fd {
            self.total_can_fd_frames = self.total_can_fd_frames.saturating_add(1);
        } else {
            self.total_can_frames = self.total_can_frames.saturating_add(1);
        }
        let key = (info.can_id, info.is_extended);
        let mut have_stats = true;
        if let Some(acc) = self.can_ids.get_mut(&key) {
            acc.frame_count = acc.frame_count.saturating_add(1);
            acc.is_fd |= info.is_fd;
            if info.dlc < acc.min_dlc {
                acc.min_dlc = info.dlc;
            }
            if info.dlc > acc.max_dlc {
                acc.max_dlc = info.dlc;
            }
            acc.timestamps.push_back(ts_rel_us);
            while acc.timestamps.len() > MAX_IOV_CAN_TIMESTAMPS_PER_ID {
                acc.timestamps.pop_front();
            }
            acc.last_frame = frame_number;
        } else if self.can_ids.len() < MAX_IOV_CAN_IDS {
            let mut timestamps = VecDeque::with_capacity(MAX_IOV_CAN_TIMESTAMPS_PER_ID);
            timestamps.push_back(ts_rel_us);
            self.can_ids.insert(
                key,
                CanIdAccum {
                    is_fd: info.is_fd,
                    frame_count: 1,
                    min_dlc: info.dlc,
                    max_dlc: info.dlc,
                    timestamps,
                    dbc_message: None,
                    first_frame: frame_number,
                    last_frame: frame_number,
                },
            );
        } else {
            self.can_ids_truncated = true;
            have_stats = false;
        }

        let dbc = self.dbc;
        if let Some(dbc) = dbc
            && let Some(msg) = dbc.find_message(info.can_id, info.is_extended)
        {
            if have_stats
                && let Some(acc) = self.can_ids.get_mut(&key)
                && acc.dbc_message.is_none()
            {
                acc.dbc_message = Some(msg.name.clone());
            }
            let t_sec = ts_rel_us as f32 / 1_000_000.0;
            decode_can_signals_with(msg, &info.data, |sig, _raw, physical_value| {
                self.record_dbc_signal(
                    info.can_id,
                    info.is_extended,
                    &msg.name,
                    t_sec,
                    frame_number,
                    sig,
                    physical_value,
                );
            });
        }

        let source = format!("CAN 0x{:X}", info.can_id);
        let target = "CAN bus";
        let track_key = can_track_key(info.can_id, info.is_extended);
        let frames = if info.is_extended {
            if let Some(hdr) = parse_j1939_header(info.can_id) {
                self.j1939.process_frame(hdr, &info.data)
            } else {
                self.process_isotp(info)
            }
        } else {
            self.process_isotp(info)
        };
        let meta = FrameMeta {
            frame_number,
            stream_id: None,
            ts_rel_us,
            source: &source,
            target,
            track_key: &track_key,
        };
        for frame in frames {
            self.record_parsed(&meta, frame);
        }
    }

    fn process_isotp(&mut self, info: &CanFrameInfo) -> Vec<ParsedIovFrame> {
        let key = (info.can_id, info.is_extended);
        match self.iso_tp.push(key, info.is_fd, &info.data) {
            IsoTpOutcome::Complete(pdu) => {
                let iso = ParsedIovFrame::new(
                    IovProtocol::IsoTp,
                    "ISO-TP PDU 重组完成",
                    None,
                    format!(
                        "ISO-TP 通道 0x{:X} 重组出 {} 字节 PDU",
                        info.can_id,
                        pdu.len()
                    ),
                    false,
                );
                let diag = if is_diag_can_id(info.can_id, info.is_extended) {
                    parse_can_diagnostic_pdu(&pdu, info.can_id, info.is_extended)
                } else {
                    None
                };
                match diag {
                    Some(diag) => vec![iso, diag],
                    None => vec![iso],
                }
            }
            IsoTpOutcome::FlowControl => {
                if !is_diag_can_id(info.can_id, info.is_extended) {
                    return Vec::new();
                }
                let fc = self.iso_tp.session_count();
                vec![ParsedIovFrame::new(
                    IovProtocol::IsoTp,
                    "FlowControl",
                    None,
                    format!(
                        "ISO-TP 流控帧 0x{:X} 数据={} 当前会话数={}",
                        info.can_id,
                        info.data
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                        fc
                    ),
                    false,
                )]
            }
            IsoTpOutcome::Pending => Vec::new(),
        }
    }

    fn record_parsed(&mut self, meta: &FrameMeta<'_>, frame: ParsedIovFrame) {
        let ParsedIovFrame {
            protocol,
            operation,
            service_or_pgn,
            detail,
            is_sensitive,
            anomaly,
            sec_access_req,
            sec_access_nrc,
            doip_reject,
            stream_offset: _,
        } = frame;

        self.total_events = self.total_events.saturating_add(1);
        {
            let stats = self.proto_stats.entry(protocol).or_default();
            stats.event_count = stats.event_count.saturating_add(1);
            if is_sensitive {
                stats.sensitive_count = stats.sensitive_count.saturating_add(1);
            }
        }

        if (sec_access_req || sec_access_nrc)
            && (self.sec_access_track.contains_key(meta.track_key)
                || self.sec_access_track.len() < MAX_SEC_ACCESS_TRACKED)
        {
            let track = self
                .sec_access_track
                .entry(meta.track_key.to_string())
                .or_insert(SecAccessTrack {
                    req_count: 0,
                    nrc_count: 0,
                    emitted: false,
                });
            if sec_access_req {
                track.req_count = track.req_count.saturating_add(1);
            }
            if sec_access_nrc {
                track.nrc_count = track.nrc_count.saturating_add(1);
            }
            let trigger = if !track.emitted
                && (track.nrc_count >= 3
                    || (track.req_count >= 4 && track.nrc_count >= 1)
                    || track.req_count >= 6)
            {
                track.emitted = true;
                Some((track.req_count, track.nrc_count))
            } else {
                None
            };
            if let Some((req_count, nrc_count)) = trigger {
                let count = req_count.max(nrc_count);
                let detail = if nrc_count == 0 {
                    format!(
                        "通道 {} 出现 {} 次高频 0x27 SecurityAccess 请求（未观测到否定响应）",
                        meta.track_key, req_count
                    )
                } else {
                    format!(
                        "通道 {} 出现 {} 次 0x27 请求与 {} 次安全访问否定响应 (NRC 0x35/0x36/0x37)",
                        meta.track_key, req_count, nrc_count
                    )
                };
                let brute = ParsedAnomaly {
                    severity: Severity::High,
                    rule_id: "IOV-UDS-SECACCESS-BRUTE",
                    title: "UDS 0x27 SecurityAccess 爆破".to_string(),
                    detail,
                    attack_tactic: "Credential Access",
                    attack_technique: "T0859",
                };
                self.record_anomaly(IovProtocol::Uds, meta, brute, count);
            }
        }

        if doip_reject {
            let key = meta.source.to_string();
            if self.doip_reject_track.contains_key(&key)
                || self.doip_reject_track.len() < MAX_DOIP_REJECT_TRACKED
            {
                let track = self
                    .doip_reject_track
                    .entry(key)
                    .or_insert(DoipRejectTrack {
                        count: 0,
                        emitted: false,
                    });
                track.count = track.count.saturating_add(1);
                if track.count >= 3 && !track.emitted {
                    track.emitted = true;
                    let count = track.count;
                    let burst = ParsedAnomaly {
                        severity: Severity::Medium,
                        rule_id: "IOV-DOIP-REJECT-BURST",
                        title: "DoIP 路由激活拒绝爆发".to_string(),
                        detail: format!(
                            "源 {} 连续出现 {} 次 RoutingActivation 拒绝响应（响应码 != 0x10）",
                            meta.source, count
                        ),
                        attack_tactic: "Impair Process Control",
                        attack_technique: "T0855",
                    };
                    self.record_anomaly(IovProtocol::DoIp, meta, burst, count);
                }
            }
        }

        if self.events.len() < MAX_IOV_EVENTS {
            self.events.push(IovEvent {
                frame_number: meta.frame_number,
                stream_id: meta.stream_id,
                ts_rel_us: meta.ts_rel_us,
                protocol,
                source: meta.source.to_string(),
                target: meta.target.to_string(),
                operation,
                service_or_pgn,
                detail,
                is_sensitive,
            });
        } else {
            self.events_truncated = true;
        }
        if let Some(anomaly) = anomaly {
            self.record_anomaly(protocol, meta, anomaly, 1);
        }
    }

    fn record_anomaly(
        &mut self,
        protocol: IovProtocol,
        meta: &FrameMeta<'_>,
        anomaly: ParsedAnomaly,
        count: u32,
    ) {
        self.total_anomalies = self.total_anomalies.saturating_add(1);
        {
            let stats = self.proto_stats.entry(protocol).or_default();
            stats.anomaly_count = stats.anomaly_count.saturating_add(1);
        }
        if self.anomalies.len() < MAX_IOV_ANOMALIES {
            self.anomalies.push(IovAnomaly {
                protocol,
                severity: anomaly.severity,
                rule_id: anomaly.rule_id.to_string(),
                title: anomaly.title,
                detail: anomaly.detail,
                source: meta.source.to_string(),
                target: meta.target.to_string(),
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

    fn finish(mut self) -> IovReport {
        let can_ids_map = std::mem::take(&mut self.can_ids);
        let mut can_summaries = Vec::with_capacity(can_ids_map.len());
        let mut pending_anomalies: Vec<PendingCanAnomaly> = Vec::new();
        for ((can_id, is_extended), mut acc) in can_ids_map {
            let mut timestamps: Vec<i64> = acc.timestamps.drain(..).collect();
            timestamps.sort_unstable();
            let mut intervals = Vec::with_capacity(timestamps.len().saturating_sub(1));
            for w in timestamps.windows(2) {
                let dt_us = w[1].saturating_sub(w[0]);
                if dt_us <= 0 {
                    continue;
                }
                intervals.push(dt_us as f64 / 1000.0);
            }
            let (median, min_i, max_i) = interval_summary(&intervals);
            let short_lt_1ms = intervals.iter().filter(|&&d| d < 1.0).count();
            let avg_fps = if timestamps.len() >= 2 {
                let first = timestamps[0];
                let last = timestamps[timestamps.len() - 1];
                let dur_ms = (last.saturating_sub(first)) as f64 / 1000.0;
                if dur_ms > 0.0 {
                    (timestamps.len() - 1) as f64 * 1000.0 / dur_ms
                } else {
                    0.0
                }
            } else {
                0.0
            };
            let is_flood = acc.frame_count >= 50 && (short_lt_1ms >= 30 || avg_fps >= 500.0);
            let protocol = if acc.is_fd {
                IovProtocol::CanFd
            } else {
                IovProtocol::Can
            };
            let source = format!("CAN 0x{can_id:X}");
            if is_flood {
                let detail = format!(
                    "CAN ID 0x{can_id:X} 帧数 {}，<1ms 极短间隔 {} 次，平均速率 {:.1} fps，疑似总线泛洪",
                    acc.frame_count, short_lt_1ms, avg_fps
                );
                pending_anomalies.push(PendingCanAnomaly {
                    protocol,
                    frame_number: acc.last_frame,
                    source: source.clone(),
                    target: "CAN bus".to_string(),
                    count: acc.frame_count.min(u32::MAX as u64) as u32,
                    anomaly: ParsedAnomaly {
                        severity: Severity::High,
                        rule_id: "IOV-CAN-FLOOD",
                        title: "CAN 总线泛洪".to_string(),
                        detail,
                        attack_tactic: "Impact",
                        attack_technique: "T0814",
                    },
                });
            } else if let Some(median) = median {
                let short_anomalies = intervals
                    .iter()
                    .filter(|&&d| d > 0.0 && d < median * 0.25)
                    .count();
                if acc.frame_count >= 10 && median >= 10.0 && short_anomalies >= 3 {
                    let detail = format!(
                        "CAN ID 0x{can_id:X} 中位周期 {:.2} ms，但出现 {} 次 < {:.2} ms 的极短异常间隔，疑似周期帧抖动或 ID 注入",
                        median,
                        short_anomalies,
                        median * 0.25
                    );
                    pending_anomalies.push(PendingCanAnomaly {
                        protocol,
                        frame_number: acc.last_frame,
                        source,
                        target: "CAN bus".to_string(),
                        count: short_anomalies as u32,
                        anomaly: ParsedAnomaly {
                            severity: Severity::High,
                            rule_id: "IOV-CAN-INJECTION",
                            title: "CAN 周期帧抖动 / 疑似 ID 注入".to_string(),
                            detail,
                            attack_tactic: "Impair Process Control",
                            attack_technique: "T0855",
                        },
                    });
                }
            }
            can_summaries.push(CanIdSummary {
                can_id,
                is_extended,
                is_fd: acc.is_fd,
                frame_count: acc.frame_count,
                min_dlc: acc.min_dlc,
                max_dlc: acc.max_dlc,
                median_interval_ms: median,
                min_interval_ms: min_i,
                max_interval_ms: max_i,
                dbc_message: acc.dbc_message,
                first_frame: acc.first_frame,
                last_frame: acc.last_frame,
            });
        }
        can_summaries.sort_by(|a, b| {
            b.frame_count
                .cmp(&a.frame_count)
                .then_with(|| a.can_id.cmp(&b.can_id))
                .then_with(|| a.is_extended.cmp(&b.is_extended))
        });
        for pending in pending_anomalies {
            let meta = FrameMeta {
                frame_number: pending.frame_number,
                stream_id: None,
                ts_rel_us: 0,
                source: &pending.source,
                target: &pending.target,
                track_key: &pending.source,
            };
            self.record_anomaly(pending.protocol, &meta, pending.anomaly, pending.count);
        }

        let mut protocol_summaries = Vec::new();
        for protocol in ALL_PROTOCOLS {
            if let Some(stats) = self.proto_stats.get(&protocol) {
                protocol_summaries.push(IovProtocolSummary {
                    protocol,
                    event_count: stats.event_count,
                    sensitive_count: stats.sensitive_count,
                    anomaly_count: stats.anomaly_count,
                });
            }
        }
        let (dbc_loaded, dbc_message_count, dbc_signal_count) = match self.dbc {
            Some(db) => (true, db.message_count, db.signal_count),
            None => (false, 0, 0),
        };
        if self.notes_suppressed > 0 && self.notes.len() < MAX_IOV_NOTES {
            let omitted = self.notes_suppressed;
            self.notes
                .push(format!("另有 {omitted} 条 IoV 提示因达到上限省略。"));
        }
        IovReport {
            total_can_frames: self.total_can_frames,
            total_can_fd_frames: self.total_can_fd_frames,
            total_events: self.total_events,
            total_anomalies: self.total_anomalies,
            dbc_loaded,
            dbc_message_count,
            dbc_signal_count,
            events_truncated: self.events_truncated,
            anomalies_truncated: self.anomalies_truncated,
            can_ids_truncated: self.can_ids_truncated,
            dbc_series_truncated: self.dbc_series_truncated,
            scan_truncated: self.scan_truncated,
            protocol_summaries,
            can_ids: can_summaries,
            dbc_series: self.dbc_series,
            events: self.events,
            anomalies: self.anomalies,
            notes: self.notes,
        }
    }
}

struct PendingCanAnomaly {
    protocol: IovProtocol,
    frame_number: u32,
    source: String,
    target: String,
    count: u32,
    anomaly: ParsedAnomaly,
}

fn interval_summary(intervals: &[f64]) -> (Option<f64>, Option<f64>, Option<f64>) {
    if intervals.is_empty() {
        return (None, None, None);
    }
    let mut sorted = intervals.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let min = sorted.first().copied();
    let max = sorted.last().copied();
    (Some(median), min, max)
}
