//! Capture file readers: Classic PCAP, PCAPNG (with DSB), and btsnoop.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::CoreError;
use crate::model::{
    CaptureFormat, CaptureIndex, CaptureStats, DecryptionSecret, IndexProgress, NO_STREAM,
    PacketMeta, PacketRecord, ReassemblyConfig, StreamSummary, TransportProto, linktype, proto,
};
use crate::protocols;
use crate::reassembly::{FragmentKey, FragmentOutcome, IpFragmentReassembler};

const PCAP_MAGIC_LE_US: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_BE_US: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_LE_NS: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
const PCAP_MAGIC_BE_NS: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const BTSNOOP_MAGIC: &[u8; 8] = b"btsnoop\0";
/// Microseconds between 0000-01-01 and the Unix epoch, as used by btsnoop.
const BTSNOOP_EPOCH_DELTA: i64 = 0x00dc_ddb3_0f2f_8000;

const READER_BUFFER_BYTES: usize = 256 * 1024;

struct TrackingFile {
    reader: BufReader<File>,
    offset: u64,
    len: u64,
}

impl TrackingFile {
    fn new(file: File, len: u64) -> Self {
        Self {
            reader: BufReader::with_capacity(READER_BUFFER_BYTES, file),
            offset: 0,
            len,
        }
    }

    fn remaining(&self) -> u64 {
        self.len.saturating_sub(self.offset)
    }

    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut total = 0usize;
        while total < buf.len() {
            match self.reader.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    self.offset = self.offset.saturating_add(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut total = 0usize;
        while total < buf.len() {
            match self.reader.read(&mut buf[total..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "抓包文件意外截断",
                    ));
                }
                Ok(n) => {
                    total += n;
                    self.offset = self.offset.saturating_add(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn seek(&mut self, target: u64) -> io::Result<u64> {
        let new_pos = self.reader.seek(SeekFrom::Start(target))?;
        self.offset = new_pos;
        Ok(new_pos)
    }

    fn discard(&mut self, n: u64) -> io::Result<u64> {
        let skip = n.min(self.remaining());
        if skip == 0 {
            return Ok(0);
        }
        let start = self.offset;
        let target = start.saturating_add(skip);
        let new_pos = self.seek(target)?;
        Ok(new_pos.saturating_sub(start))
    }
}

fn cancelled_index_error() -> CoreError {
    CoreError::Io(io::Error::new(io::ErrorKind::Interrupted, "已取消索引"))
}

fn read_u16(bytes: &[u8], off: usize, le: bool) -> u16 {
    let b = [
        *bytes.get(off).unwrap_or(&0),
        *bytes.get(off + 1).unwrap_or(&0),
    ];
    if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

fn read_u32(bytes: &[u8], off: usize, le: bool) -> u32 {
    let b = [
        *bytes.get(off).unwrap_or(&0),
        *bytes.get(off + 1).unwrap_or(&0),
        *bytes.get(off + 2).unwrap_or(&0),
        *bytes.get(off + 3).unwrap_or(&0),
    ];
    if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

fn read_u64(bytes: &[u8], off: usize, le: bool) -> u64 {
    let mut b = [0u8; 8];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = *bytes.get(off + i).unwrap_or(&0);
    }
    if le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    a: (IpAddr, u16),
    b: (IpAddr, u16),
}

impl FlowKey {
    fn new(proto: u8, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Self {
        let ea = (src, sport);
        let eb = (dst, dport);
        if ea <= eb {
            Self {
                proto,
                a: ea,
                b: eb,
            }
        } else {
            Self {
                proto,
                a: eb,
                b: ea,
            }
        }
    }
}

const MAX_INDEX_STREAMS: usize = 500_000;
const MAX_INDEX_META_ENTRIES: usize = 500_000;
/// Hard cap on indexed packets regardless of capture file size.
const MAX_INDEX_PACKETS: usize = 2_000_000;
/// Hard cap on total entries retained in `stream_packets`.
const MAX_INDEX_STREAM_PACKET_ENTRIES: usize = 2_000_000;
/// Conservative per-packet index memory estimate used with `max_global_bytes`.
const INDEX_PACKET_ESTIMATE_BYTES: usize = 64;
const MAX_INDEX_WARNINGS: usize = 16;

struct FlowState {
    stream_id: u32,
    seen_fin_or_rst: bool,
    initial_syn_seq: Option<u32>,
    seen_non_syn: bool,
}

struct IndexBuilder<'a, F> {
    config: ReassemblyConfig,
    file_size: u64,
    on_progress: F,
    cancel: Option<&'a AtomicBool>,
    packets: Vec<PacketRecord>,
    dir_b2a: Vec<u8>,
    ts_missing: Vec<u8>,
    streams: Vec<StreamSummary>,
    stream_packets: Vec<Vec<u32>>,
    meta: HashMap<u32, PacketMeta>,
    secrets: Vec<DecryptionSecret>,
    stats: CaptureStats,
    base_ts_us: Option<i64>,
    min_ts_us: Option<i64>,
    max_ts_us: Option<i64>,
    flows: HashMap<FlowKey, FlowState>,
    next_tcp_ord: u32,
    next_udp_ord: u32,
    fragments: IpFragmentReassembler,
    reassembled_frags: HashMap<u32, (u8, Vec<u8>)>,
    frag_cache_bytes: usize,
    non_stream_endpoints: HashMap<u32, (IpAddr, IpAddr)>,
    tcp_flags_per_pkt: Vec<u8>,
    meta_bytes: usize,
    btsnoop_datalink: u32,
    btsnoop_flags: Vec<u32>,
    cancel_tick: u32,
    max_index_packets: usize,
    max_stream_packet_entries: usize,
    stream_packet_entries: usize,
    packet_limit_reached: bool,
}

impl<'a, F: FnMut(IndexProgress)> IndexBuilder<'a, F> {
    fn new(
        config: &ReassemblyConfig,
        file_size: u64,
        on_progress: F,
        cancel: Option<&'a AtomicBool>,
    ) -> Self {
        let max_index_packets =
            MAX_INDEX_PACKETS.min((config.max_global_bytes / INDEX_PACKET_ESTIMATE_BYTES).max(1));
        Self {
            config: config.clone(),
            file_size,
            on_progress,
            cancel,
            packets: Vec::new(),
            dir_b2a: Vec::new(),
            ts_missing: Vec::new(),
            streams: Vec::new(),
            stream_packets: Vec::new(),
            meta: HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats {
                file_size,
                ..CaptureStats::default()
            },
            base_ts_us: None,
            min_ts_us: None,
            max_ts_us: None,
            flows: HashMap::new(),
            next_tcp_ord: 0,
            next_udp_ord: 0,
            fragments: IpFragmentReassembler::with_config(config),
            reassembled_frags: HashMap::new(),
            frag_cache_bytes: 0,
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            meta_bytes: 0,
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            cancel_tick: 0,
            max_index_packets,
            max_stream_packet_entries: MAX_INDEX_STREAM_PACKET_ENTRIES.min(max_index_packets),
            stream_packet_entries: 0,
            packet_limit_reached: false,
        }
    }

    fn push_warning(&mut self, warning: &str) {
        if self.stats.warnings.len() < MAX_INDEX_WARNINGS
            && !self.stats.warnings.iter().any(|w| w == warning)
        {
            self.stats.warnings.push(warning.to_string());
        }
    }

    fn is_cancelled(&mut self) -> bool {
        let tick = self.cancel_tick;
        self.cancel_tick = tick.wrapping_add(1);
        (tick & 63) == 0 && self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn emit_progress(&mut self, bytes_read: u64) {
        let progress = IndexProgress {
            bytes_read,
            total_bytes: self.file_size,
            packets_indexed: self.packets.len() as u64,
        };
        (self.on_progress)(progress);
    }

    #[allow(clippy::too_many_arguments)]
    fn process_packet(
        &mut self,
        bytes: &[u8],
        link_type: u16,
        caplen: u32,
        origlen: u32,
        file_offset: u64,
        ts_us: Option<i64>,
        bytes_read: u64,
        b2a_override: Option<bool>,
    ) -> bool {
        let packet_index = self.packets.len();
        if packet_index >= self.max_index_packets {
            self.packet_limit_reached = true;
            self.push_warning("索引包数达到上限，已截断后续抓包记录。");
            return false;
        }
        let Ok(packet_index_u32) = u32::try_from(packet_index) else {
            self.packet_limit_reached = true;
            self.push_warning("包序号超出 u32 范围，已截断后续抓包记录。");
            return false;
        };
        let missing_ts = ts_us.is_none();
        if let Some(ts) = ts_us {
            if self.base_ts_us.is_none() {
                self.base_ts_us = Some(ts);
            }
            self.min_ts_us = Some(self.min_ts_us.map_or(ts, |v| v.min(ts)));
            self.max_ts_us = Some(self.max_ts_us.map_or(ts, |v| v.max(ts)));
        }

        let mut parsed = protocols::parse_packet_meta(bytes, link_type);
        if caplen < origlen {
            parsed.proto_flags |= proto::TRUNCATED;
        }

        if let Some(frag) = parsed.ipv4_fragment.clone()
            && let (Some(IpAddr::V4(src)), Some(IpAddr::V4(dst))) = (parsed.src_ip, parsed.dst_ip)
        {
            let start = frag.payload_offset;
            if let Some(end) = start.checked_add(frag.payload_len)
                && let Some(fragment_payload) = bytes.get(start..end)
            {
                let key = FragmentKey::new(src, dst, frag.id, frag.protocol);
                let now_us = ts_us.unwrap_or_else(|| self.max_ts_us.unwrap_or(0));
                match self.fragments.push(
                    key,
                    frag.offset,
                    frag.more_fragments,
                    fragment_payload,
                    now_us,
                ) {
                    FragmentOutcome::Complete(full) => {
                        protocols::reparse_reassembled(&mut parsed, frag.protocol, &full);
                        let max_frag_cache_bytes =
                            (self.config.max_global_bytes / 4).min(64 * 1024 * 1024);
                        if self.frag_cache_bytes.saturating_add(full.len()) <= max_frag_cache_bytes
                        {
                            self.frag_cache_bytes =
                                self.frag_cache_bytes.saturating_add(full.len());
                            self.reassembled_frags
                                .insert(packet_index_u32, (frag.protocol, full));
                        } else {
                            self.stats.frag_cache_dropped =
                                self.stats.frag_cache_dropped.saturating_add(1);
                        }
                    }
                    FragmentOutcome::Pending | FragmentOutcome::Dropped => {}
                }
            }
        }

        let flags = parsed.proto_flags;
        let mut stream_id = NO_STREAM;
        let mut is_b2a = false;
        let max_stream_bytes = self.config.max_stream_bytes as u64;

        let transport_kind = parsed.transport;
        if matches!(
            transport_kind,
            Some(TransportProto::Tcp) | Some(TransportProto::Udp)
        ) && let (Some(src_ip), Some(dst_ip), Some(sp), Some(dp)) = (
            parsed.src_ip,
            parsed.dst_ip,
            parsed.src_port,
            parsed.dst_port,
        ) {
            let proto_num = if transport_kind == Some(TransportProto::Tcp) {
                6u8
            } else {
                17u8
            };
            let key = FlowKey::new(proto_num, src_ip, sp, dst_ip, dp);
            let is_tcp = transport_kind == Some(TransportProto::Tcp);
            let tcp_flags = parsed.tcp_flags;
            let is_pure_syn = is_tcp && (tcp_flags & 0x02 != 0) && (tcp_flags & 0x10 == 0);
            let tcp_seq = parsed.tcp_seq.unwrap_or(0);
            let should_split = self.flows.get(&key).is_some_and(|state| {
                is_pure_syn
                    && (state.seen_fin_or_rst
                        || state
                            .initial_syn_seq
                            .is_some_and(|s| Some(s) != parsed.tcp_seq)
                        || (state.initial_syn_seq.is_none() && state.seen_non_syn))
            });
            let id = if should_split || !self.flows.contains_key(&key) {
                if self.streams.len() >= MAX_INDEX_STREAMS {
                    self.stats.streams_dropped = self.stats.streams_dropped.saturating_add(1);
                    u32::MAX
                } else {
                    let id = self.streams.len() as u32;
                    let proto_stream_ord = if is_tcp {
                        let ord = self.next_tcp_ord;
                        self.next_tcp_ord = self.next_tcp_ord.saturating_add(1);
                        ord
                    } else {
                        let ord = self.next_udp_ord;
                        self.next_udp_ord = self.next_udp_ord.saturating_add(1);
                        ord
                    };
                    self.streams.push(StreamSummary {
                        id,
                        proto_stream_ord,
                        proto: transport_kind.unwrap_or(TransportProto::Other(proto_num)),
                        src_ip,
                        dst_ip,
                        src_port: sp,
                        dst_port: dp,
                        packet_count: 0,
                        bytes_a2b: 0,
                        bytes_b2a: 0,
                        first_pkt: packet_index_u32,
                        last_pkt: packet_index_u32,
                        truncated: false,
                        app_proto: None,
                    });
                    self.stream_packets.push(Vec::new());
                    self.flows.insert(
                        key,
                        FlowState {
                            stream_id: id,
                            seen_fin_or_rst: false,
                            initial_syn_seq: if is_pure_syn { Some(tcp_seq) } else { None },
                            seen_non_syn: is_tcp && !is_pure_syn,
                        },
                    );
                    id
                }
            } else if let Some(state) = self.flows.get_mut(&key) {
                if is_tcp {
                    if is_pure_syn && state.initial_syn_seq.is_none() {
                        state.initial_syn_seq = Some(tcp_seq);
                    } else if !is_pure_syn {
                        state.seen_non_syn = true;
                    }
                }
                state.stream_id
            } else {
                NO_STREAM
            };
            if id != NO_STREAM {
                if is_tcp
                    && (tcp_flags & 0x01 != 0 || tcp_flags & 0x04 != 0)
                    && let Some(state) = self.flows.get_mut(&key)
                {
                    state.seen_fin_or_rst = true;
                }
                let mut stream_entries_truncated = false;
                if self.stream_packet_entries < self.max_stream_packet_entries {
                    if let Some(list) = self.stream_packets.get_mut(id as usize) {
                        list.push(packet_index_u32);
                        self.stream_packet_entries = self.stream_packet_entries.saturating_add(1);
                    } else {
                        stream_entries_truncated = true;
                    }
                } else {
                    stream_entries_truncated = true;
                    self.push_warning("每流包索引总条目达到上限，已截断流包列表。");
                }
                if let Some(summary) = self.streams.get_mut(id as usize) {
                    stream_id = id;
                    if stream_entries_truncated {
                        summary.truncated = true;
                    }
                    is_b2a = !(src_ip == summary.src_ip && sp == summary.src_port);
                    let payload_len = parsed.l4_payload_len as u64;
                    summary.packet_count = summary.packet_count.saturating_add(1);
                    summary.last_pkt = packet_index_u32;
                    if is_b2a {
                        summary.bytes_b2a = summary.bytes_b2a.saturating_add(payload_len);
                    } else {
                        summary.bytes_a2b = summary.bytes_a2b.saturating_add(payload_len);
                    }
                    if summary.bytes_a2b.saturating_add(summary.bytes_b2a) > max_stream_bytes {
                        summary.truncated = true;
                    }
                    if caplen < origlen {
                        summary.truncated = true;
                    }
                    if summary.app_proto.is_none() {
                        summary.app_proto = app_proto_name(flags);
                    }
                }
            }
        }

        if let Some(dir) = b2a_override {
            is_b2a = dir;
        }

        if stream_id == NO_STREAM
            && let (Some(src), Some(dst)) = (parsed.src_ip, parsed.dst_ip)
        {
            if self.non_stream_endpoints.len() < 200_000 {
                self.non_stream_endpoints
                    .insert(packet_index_u32, (src, dst));
            } else {
                self.stats.non_stream_endpoints_dropped =
                    self.stats.non_stream_endpoints_dropped.saturating_add(1);
            }
        }

        if flags & proto::MALFORMED != 0 {
            self.stats.malformed_count = self.stats.malformed_count.saturating_add(1);
            if parsed.summary.starts_with("Unsupported link type ") && !linktype::is_can(link_type)
            {
                self.stats.unsupported_linktype_count =
                    self.stats.unsupported_linktype_count.saturating_add(1);
            }
        }
        if flags & proto::TRUNCATED != 0 {
            self.stats.truncated_count = self.stats.truncated_count.saturating_add(1);
        }
        if flags & proto::WIRELESS_80211 != 0 || matches!(link_type, 105 | 127) {
            self.stats.has_wireless = true;
        }
        if flags & proto::BLUETOOTH != 0 {
            self.stats.has_bluetooth = true;
        }
        if linktype::is_can(link_type) || parsed.can.is_some() {
            self.stats.has_can = true;
        }
        if missing_ts {
            self.stats.no_ts_count = self.stats.no_ts_count.saturating_add(1);
        }

        let app_flags = proto::HTTP | proto::DNS | proto::TLS | proto::FTP | proto::SMTP;
        let tls_app_data_only = flags & app_flags == proto::TLS && parsed.tls_application_data;
        if flags & app_flags != 0 && !tls_app_data_only {
            let max_meta_bytes = (self.config.max_global_bytes / 4).min(128 * 1024 * 1024);
            let summary = if parsed.summary.is_empty() {
                "Application packet".to_string()
            } else {
                std::mem::take(&mut parsed.summary)
            };
            let est_bytes = std::mem::size_of::<PacketMeta>()
                .saturating_add(summary.len())
                .saturating_add(parsed.http_method.as_ref().map_or(0, String::len))
                .saturating_add(parsed.http_uri.as_ref().map_or(0, String::len))
                .saturating_add(parsed.http_host.as_ref().map_or(0, String::len))
                .saturating_add(parsed.dns_qname.as_ref().map_or(0, String::len))
                .saturating_add(parsed.tls_sni.as_ref().map_or(0, String::len))
                .saturating_add(parsed.tls_alpn.as_ref().map_or(0, String::len))
                .saturating_add(parsed.tls_ja3.as_ref().map_or(0, String::len))
                .saturating_add(parsed.tls_ja3s.as_ref().map_or(0, String::len));
            if self.meta.len() >= MAX_INDEX_META_ENTRIES
                || self.meta_bytes.saturating_add(est_bytes) > max_meta_bytes
            {
                self.stats.meta_dropped = self.stats.meta_dropped.saturating_add(1);
            } else {
                self.meta_bytes = self.meta_bytes.saturating_add(est_bytes);
                let meta = PacketMeta {
                    summary,
                    http_method: std::mem::take(&mut parsed.http_method),
                    http_uri: std::mem::take(&mut parsed.http_uri),
                    http_host: std::mem::take(&mut parsed.http_host),
                    http_status: parsed.http_status,
                    dns_qname: std::mem::take(&mut parsed.dns_qname),
                    tls_sni: std::mem::take(&mut parsed.tls_sni),
                    tls_alpn: std::mem::take(&mut parsed.tls_alpn),
                    tls_ja3: std::mem::take(&mut parsed.tls_ja3),
                    tls_ja3s: std::mem::take(&mut parsed.tls_ja3s),
                    tcp_flags: parsed.tcp_flags,
                    is_b2a,
                };
                self.meta.insert(packet_index_u32, meta);
            }
        }

        let ts_rel_us = match ts_us {
            Some(ts) => ts.saturating_sub(self.base_ts_us.unwrap_or(ts)),
            None => 0,
        };
        let record = PacketRecord {
            file_offset,
            ts_rel_us,
            caplen,
            origlen,
            stream_id,
            proto_flags: flags,
            link_type,
        };
        let byte_idx = packet_index >> 3;
        while self.dir_b2a.len() <= byte_idx {
            self.dir_b2a.push(0);
        }
        while self.ts_missing.len() <= byte_idx {
            self.ts_missing.push(0);
        }
        if let Some(slot) = self.dir_b2a.get_mut(byte_idx)
            && is_b2a
        {
            *slot |= 1 << (packet_index & 7);
        }
        if let Some(slot) = self.ts_missing.get_mut(byte_idx)
            && missing_ts
        {
            *slot |= 1 << (packet_index & 7);
        }
        let mut tcp_flags_cached = parsed.tcp_flags;
        if parsed.can.is_some() && flags & proto::TCP == 0 {
            tcp_flags_cached |= crate::model::CAN_PACKET_MARKER;
        }
        self.tcp_flags_per_pkt.push(tcp_flags_cached);
        self.packets.push(record);
        if (self.packets.len() & 1023) == 0 {
            self.emit_progress(bytes_read);
        }
        true
    }

    fn finish(
        mut self,
        path: &Path,
        format: CaptureFormat,
        capture_identity: Option<crate::model::CaptureIdentityRecord>,
    ) -> CaptureIndex {
        if let Some(max_ts) = self.max_ts_us {
            self.fragments.expire(max_ts);
        }
        let base_ts_us = self.base_ts_us.unwrap_or(0);
        let duration_ms = match (self.min_ts_us, self.max_ts_us) {
            (Some(min), Some(max)) => (max.saturating_sub(min).max(0) as u64) / 1000,
            _ => 0,
        };
        let mut stats = self.stats;
        stats.packet_count = self.packets.len() as u64;
        stats.file_size = self.file_size;
        stats.duration_ms = duration_ms;
        stats.fragment_drops = self.fragments.drops();
        stats.dsb_count = stats.pcapng_dsb_count;
        let max_global_bytes = self.config.max_global_bytes;
        CaptureIndex {
            path: PathBuf::from(path),
            format,
            base_ts_us,
            packets: self.packets,
            dir_b2a: self.dir_b2a,
            streams: self.streams,
            meta: self.meta,
            secrets: self.secrets,
            stats,
            stream_packets: self.stream_packets,
            ts_missing: self.ts_missing,
            reassembled_frags: self.reassembled_frags,
            non_stream_endpoints: self.non_stream_endpoints,
            tcp_flags_per_pkt: self.tcp_flags_per_pkt,
            btsnoop_datalink: self.btsnoop_datalink,
            btsnoop_flags: self.btsnoop_flags,
            max_global_bytes,
            capture_identity,
        }
    }
}

fn app_proto_name(flags: u16) -> Option<String> {
    if flags & proto::HTTP != 0 {
        Some("HTTP".to_string())
    } else if flags & proto::TLS != 0 {
        Some("TLS".to_string())
    } else if flags & proto::DNS != 0 {
        Some("DNS".to_string())
    } else if flags & proto::FTP != 0 {
        Some("FTP".to_string())
    } else if flags & proto::SMTP != 0 {
        Some("SMTP".to_string())
    } else {
        None
    }
}

/// Index a capture file in one streaming pass, recording payload offsets only.
pub fn index_capture<F>(
    path: &Path,
    config: &ReassemblyConfig,
    on_progress: F,
) -> Result<CaptureIndex, CoreError>
where
    F: FnMut(IndexProgress),
{
    index_capture_cancellable(path, config, None, on_progress)
}

/// Cancellable variant of [`index_capture`].
pub fn index_capture_cancellable<F>(
    path: &Path,
    config: &ReassemblyConfig,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> Result<CaptureIndex, CoreError>
where
    F: FnMut(IndexProgress),
{
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(cancelled_index_error());
    }
    let (mut file, file_identity) = crate::model::open_capture_readonly(path)?;
    let canonical_path = std::fs::canonicalize(path)?;
    let file_size = file.metadata()?.len();
    let mut head = [0u8; 16];
    let mut head_len = 0usize;
    while head_len < head.len() {
        match file.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    file.seek(SeekFrom::Start(0))?;
    let mut tf = TrackingFile::new(file, file_size);
    let mut builder = IndexBuilder::new(config, file_size, &mut on_progress, cancel);

    let format;
    if head_len >= 4 && head[..4] == PCAP_MAGIC_LE_US {
        format = CaptureFormat::Pcap;
        parse_pcap(&mut tf, &mut builder, true, false)?;
    } else if head_len >= 4 && head[..4] == PCAP_MAGIC_BE_US {
        format = CaptureFormat::Pcap;
        parse_pcap(&mut tf, &mut builder, false, false)?;
    } else if head_len >= 4 && head[..4] == PCAP_MAGIC_LE_NS {
        format = CaptureFormat::Pcap;
        parse_pcap(&mut tf, &mut builder, true, true)?;
    } else if head_len >= 4 && head[..4] == PCAP_MAGIC_BE_NS {
        format = CaptureFormat::Pcap;
        parse_pcap(&mut tf, &mut builder, false, true)?;
    } else if head_len >= 4 && head[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        format = CaptureFormat::PcapNg;
        parse_pcapng(&mut tf, &mut builder)?;
    } else if head_len >= 8 && &head[..8] == BTSNOOP_MAGIC {
        format = CaptureFormat::Btsnoop;
        parse_btsnoop(&mut tf, &mut builder)?;
    } else {
        return Err(CoreError::UnsupportedFormat(
            "无法识别的抓包文件头（支持 PCAP、PCAPNG、btsnoop）".to_string(),
        ));
    }

    builder.emit_progress(tf.offset.min(file_size));
    crate::model::register_capture_identity(path, &canonical_path, file_identity);
    let id_record = crate::model::CaptureIdentityRecord {
        canonical: canonical_path.clone(),
        identity: file_identity,
    };
    Ok(builder.finish(&canonical_path, format, Some(id_record)))
}

fn parse_pcap<F: FnMut(IndexProgress)>(
    tf: &mut TrackingFile,
    builder: &mut IndexBuilder<'_, F>,
    le: bool,
    nanos: bool,
) -> Result<(), CoreError> {
    let mut header = [0u8; 24];
    let n = tf.read_full(&mut header)?;
    if n < 24 {
        return Err(CoreError::Malformed("PCAP 全局头不足 24 字节".to_string()));
    }
    let link_type_raw = read_u32(&header, 20, le);
    let link_type = (link_type_raw & 0x0fff_ffff).min(u16::MAX as u32) as u16;
    let mut scratch: Vec<u8> = Vec::new();

    loop {
        if builder.packet_limit_reached {
            break;
        }
        if builder.is_cancelled() {
            return Err(cancelled_index_error());
        }
        if tf.remaining() == 0 {
            break;
        }
        let mut rh = [0u8; 16];
        let got = tf.read_full(&mut rh)?;
        if got == 0 {
            break;
        }
        if got < 16 {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let ts_sec = read_u32(&rh, 0, le) as i64;
        let ts_sub = read_u32(&rh, 4, le) as i64;
        let caplen = read_u32(&rh, 8, le);
        let origlen = read_u32(&rh, 12, le);
        if caplen as u64 > tf.remaining() {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let Ok(caplen_usize) = usize::try_from(caplen) else {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        };
        if caplen as u64 > builder.config.max_packet_bytes as u64 {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            tf.discard(caplen as u64)?;
            continue;
        }
        let file_offset = tf.offset;
        scratch.resize(caplen_usize, 0);
        if let Err(e) = tf.read_exact(&mut scratch) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            return Err(CoreError::Io(e));
        }
        let ts_us = ts_sec.saturating_mul(1_000_000).saturating_add(if nanos {
            ts_sub / 1000
        } else {
            ts_sub
        });
        let bytes_read = tf.offset;
        if !builder.process_packet(
            &scratch,
            link_type,
            caplen,
            origlen,
            file_offset,
            Some(ts_us),
            bytes_read,
            None,
        ) {
            break;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct PcapNgInterface {
    link_type: u16,
    snaplen: u32,
    tsresol: u8,
    binary_res: bool,
    tsoffset_sec: i64,
}

impl Default for PcapNgInterface {
    fn default() -> Self {
        Self {
            link_type: 0,
            snaplen: 0,
            tsresol: 6,
            binary_res: false,
            tsoffset_sec: 0,
        }
    }
}

impl PcapNgInterface {
    fn convert_ts(&self, ticks: u64) -> i64 {
        let exp = (self.tsresol & 0x7f) as u32;
        let us: u128 = if self.binary_res {
            if exp >= 128 {
                0
            } else {
                ((ticks as u128).saturating_mul(1_000_000)) >> exp
            }
        } else {
            match 10u128.checked_pow(exp) {
                Some(denom) if denom != 0 => match (ticks as u128).checked_mul(1_000_000) {
                    Some(numer) => numer / denom,
                    None => 0,
                },
                _ => 0,
            }
        };
        let total = us as i128 + (self.tsoffset_sec as i128) * 1_000_000i128;
        total.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

fn parse_pcapng_iface(body: &[u8], le: bool) -> Option<PcapNgInterface> {
    if body.len() < 8 {
        return None;
    }
    let link_type = read_u16(body, 0, le);
    let snaplen = read_u32(body, 4, le);
    let mut iface = PcapNgInterface {
        link_type,
        snaplen,
        ..PcapNgInterface::default()
    };
    let mut p = 8usize;
    while p.saturating_add(4) <= body.len() {
        let code = read_u16(body, p, le);
        let len = read_u16(body, p + 2, le) as usize;
        p += 4;
        if code == 0 {
            break;
        }
        let val_end = p.saturating_add(len).min(body.len());
        let Some(val) = body.get(p..val_end) else {
            break;
        };
        match code {
            9 if !val.is_empty() => {
                if let Some(&v) = val.first() {
                    iface.binary_res = v & 0x80 != 0;
                    iface.tsresol = v & 0x7f;
                }
            }
            14 if len >= 8 => {
                if let Some(ts_bytes) = body.get(p..p.saturating_add(8)) {
                    iface.tsoffset_sec = read_u64(ts_bytes, 0, le) as i64;
                }
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        p = p.saturating_add(padded);
    }
    Some(iface)
}

fn parse_pcapng<F: FnMut(IndexProgress)>(
    tf: &mut TrackingFile,
    builder: &mut IndexBuilder<'_, F>,
) -> Result<(), CoreError> {
    let mut le = true;
    let mut saw_shb = false;
    let mut interfaces: Vec<PcapNgInterface> = Vec::new();
    let mut scratch: Vec<u8> = Vec::new();

    loop {
        if builder.packet_limit_reached {
            break;
        }
        if builder.is_cancelled() {
            return Err(cancelled_index_error());
        }
        if tf.remaining() == 0 {
            break;
        }
        let block_start = tf.offset;
        let mut hdr = [0u8; 8];
        let got = tf.read_full(&mut hdr)?;
        if got == 0 {
            break;
        }
        if got < 8 {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let raw_type = [hdr[0], hdr[1], hdr[2], hdr[3]];
        if raw_type == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section Header Block.
            let mut bom = [0u8; 4];
            let got = tf.read_full(&mut bom)?;
            if got < 4 {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            let new_le = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                true
            } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                false
            } else {
                return Err(CoreError::Malformed(
                    "PCAPNG Section Header 字节序标记无效".to_string(),
                ));
            };
            le = new_le;
            saw_shb = true;
            let total_len = read_u32(&hdr, 4, le) as u64;
            if total_len < 28 || !total_len.is_multiple_of(4) {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            let already = 12u64;
            let need = total_len - already;
            if need < 4 || need > tf.remaining() {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                let rem = tf.remaining();
                tf.discard(rem)?;
                break;
            }
            tf.discard(need - 4)?;
            let mut tr = [0u8; 4];
            let got = tf.read_full(&mut tr)?;
            if got < 4 || read_u32(&tr, 0, le) as u64 != total_len {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            interfaces.clear();
            continue;
        }
        if !saw_shb {
            return Err(CoreError::Malformed(
                "PCAPNG 缺少 Section Header Block".to_string(),
            ));
        }

        let block_type = read_u32(&hdr, 0, le);
        let total_len = read_u32(&hdr, 4, le) as u64;
        if total_len < 12 || !total_len.is_multiple_of(4) {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let Ok(body_len) = usize::try_from(total_len - 12) else {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        };
        if (body_len as u64).saturating_add(4) > tf.remaining() {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            let rem = tf.remaining();
            tf.discard(rem)?;
            break;
        }
        // For DSB (block type 10), inspect only its 8-byte header and discard secret bytes
        // so raw decryption secrets are never buffered in memory.
        if block_type == 10 {
            if body_len < 8 {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                tf.discard(body_len as u64)?;
                let mut tr = [0u8; 4];
                let got = tf.read_full(&mut tr)?;
                if got < 4 || read_u32(&tr, 0, le) as u64 != total_len {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    break;
                }
                continue;
            }
            let mut dsb_hdr = [0u8; 8];
            let got_hdr = tf.read_full(&mut dsb_hdr)?;
            if got_hdr < 8 {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            let remaining_body = (body_len - 8) as u64;
            tf.discard(remaining_body)?;
            let mut tr = [0u8; 4];
            let got = tf.read_full(&mut tr)?;
            if got < 4 || read_u32(&tr, 0, le) as u64 != total_len {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            let secret_type = read_u32(&dsb_hdr, 0, le);
            let secret_len = read_u32(&dsb_hdr, 4, le) as u64;
            if 8u64.saturating_add(secret_len) > body_len as u64 {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                continue;
            }
            builder.stats.pcapng_dsb_count = builder.stats.pcapng_dsb_count.saturating_add(1);
            if secret_type == crate::tls::PCAPNG_DSB_TYPE_TLSK {
                builder.stats.tls_dsb_count = builder.stats.tls_dsb_count.saturating_add(1);
            }
            continue;
        }
        // Allow bounded block overhead (EPB 20 B header + options/padding, SPB 4 B origlen)
        // while still validating actual `caplen <= max_packet_bytes` inside EPB/SPB parsing.
        let max_block_body = if matches!(block_type, 3 | 6) {
            builder.config.max_packet_bytes.saturating_add(65_536)
        } else {
            builder.config.max_packet_bytes
        };
        if body_len > max_block_body {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            tf.discard(body_len as u64)?;
            let mut tr = [0u8; 4];
            let got = tf.read_full(&mut tr)?;
            if got < 4 || read_u32(&tr, 0, le) as u64 != total_len {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            continue;
        }

        let has_body = matches!(block_type, 1 | 3 | 6);
        if has_body {
            scratch.resize(body_len, 0);
            if let Err(e) = tf.read_exact(&mut scratch) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    break;
                }
                return Err(CoreError::Io(e));
            }
        } else {
            tf.discard(body_len as u64)?;
        }
        let mut tr = [0u8; 4];
        let got = tf.read_full(&mut tr)?;
        if got < 4 || read_u32(&tr, 0, le) as u64 != total_len {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }

        const MAX_PCAPNG_INTERFACES: usize = 4_096;
        match block_type {
            1 => {
                if has_body {
                    if interfaces.len() >= MAX_PCAPNG_INTERFACES {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        builder.push_warning(
                            "PCAPNG 接口定义块 (IDB) 数量达到上限 4096，已忽略后续接口。",
                        );
                    } else if let Some(iface) = parse_pcapng_iface(&scratch, le) {
                        interfaces.push(iface);
                    } else {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        interfaces.push(PcapNgInterface::default());
                    }
                }
            }
            6 => {
                if has_body {
                    if scratch.len() < 20 {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        continue;
                    }
                    let iface_id = read_u32(&scratch, 0, le) as usize;
                    let ts_high = read_u32(&scratch, 4, le) as u64;
                    let ts_low = read_u32(&scratch, 8, le) as u64;
                    let caplen = read_u32(&scratch, 12, le);
                    let origlen = read_u32(&scratch, 16, le);
                    let Some(iface) = interfaces.get(iface_id).copied() else {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        continue;
                    };
                    let Ok(caplen_usize) = usize::try_from(caplen) else {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        continue;
                    };
                    if caplen as u64 > builder.config.max_packet_bytes as u64 {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        continue;
                    }
                    let Some(data) = 20usize
                        .checked_add(caplen_usize)
                        .and_then(|end| scratch.get(20..end))
                    else {
                        builder.stats.malformed_count =
                            builder.stats.malformed_count.saturating_add(1);
                        continue;
                    };
                    let file_offset = block_start + 8 + 20;
                    let ticks = (ts_high << 32) | ts_low;
                    let ts_us = iface.convert_ts(ticks);
                    let bytes_read = tf.offset;
                    if !builder.process_packet(
                        data,
                        iface.link_type,
                        caplen,
                        origlen,
                        file_offset,
                        Some(ts_us),
                        bytes_read,
                        None,
                    ) {
                        break;
                    }
                }
            }
            3 if has_body => {
                if scratch.len() < 4 {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    continue;
                }
                let Some(iface) = interfaces.first().copied() else {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    continue;
                };
                let origlen = read_u32(&scratch, 0, le);
                let Some(avail) = scratch.get(4..) else {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    continue;
                };
                let mut cap = origlen as usize;
                if iface.snaplen > 0 {
                    cap = cap.min(iface.snaplen as usize);
                }
                cap = cap.min(avail.len());
                if cap > builder.config.max_packet_bytes {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    continue;
                }
                let Some(payload) = avail.get(..cap) else {
                    builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                    continue;
                };
                let file_offset = block_start + 8 + 4;
                let bytes_read = tf.offset;
                if !builder.process_packet(
                    payload,
                    iface.link_type,
                    cap as u32,
                    origlen,
                    file_offset,
                    None,
                    bytes_read,
                    None,
                ) {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_btsnoop<F: FnMut(IndexProgress)>(
    tf: &mut TrackingFile,
    builder: &mut IndexBuilder<'_, F>,
) -> Result<(), CoreError> {
    let mut header = [0u8; 16];
    let got = tf.read_full(&mut header)?;
    if got < 16 {
        return Err(CoreError::Malformed(
            "btsnoop 文件头不足 16 字节".to_string(),
        ));
    }
    if &header[..8] != BTSNOOP_MAGIC {
        return Err(CoreError::UnsupportedFormat(
            "btsnoop magic 不匹配".to_string(),
        ));
    }
    let version = read_u32(&header, 8, false);
    if version != 1 {
        return Err(CoreError::UnsupportedFormat(format!(
            "不支持的 btsnoop 版本：{version}（仅支持 v1）"
        )));
    }
    let datalink = read_u32(&header, 12, false);
    // Map btsnoop datalink types strictly to standard libpcap LINKTYPE constants.
    // btsnoop stores direction in record flags, not inside the packet bytes.
    let link_type = match datalink {
        1001 => crate::model::linktype::BLUETOOTH_HCI_H4, // H1 un-encapsulated HCI (type reconstructed from flags)
        1002 => crate::model::linktype::BLUETOOTH_HCI_H4, // H4 HCI UART
        2001 => crate::model::linktype::BLUETOOTH_LINUX_MONITOR, // Linux Monitor
        1003 | 1004 => {
            return Err(CoreError::UnsupportedFormat(format!(
                "暂不支持 btsnoop datalink {datalink}（BCSP / H5）"
            )));
        }
        other => {
            return Err(CoreError::UnsupportedFormat(format!(
                "不支持的 btsnoop datalink 类型：{other}"
            )));
        }
    };

    builder.btsnoop_datalink = datalink;
    let mut scratch: Vec<u8> = Vec::new();

    loop {
        if builder.packet_limit_reached {
            break;
        }
        if builder.is_cancelled() {
            return Err(cancelled_index_error());
        }
        if tf.remaining() == 0 {
            break;
        }
        let mut rh = [0u8; 24];
        let got = tf.read_full(&mut rh)?;
        if got == 0 {
            break;
        }
        if got < 24 {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let origlen = read_u32(&rh, 0, false);
        let caplen = read_u32(&rh, 4, false);
        let flags = read_u32(&rh, 8, false);
        let is_recv = flags & 0x01 != 0;
        let _cmd_or_event = flags & 0x02 != 0;
        let ts_raw = read_u64(&rh, 16, false) as i64;
        if caplen as u64 > tf.remaining() {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        }
        let Ok(caplen_usize) = usize::try_from(caplen) else {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            break;
        };
        if caplen as u64 > builder.config.max_packet_bytes as u64 {
            builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
            tf.discard(caplen as u64)?;
            continue;
        }
        let file_offset = tf.offset;
        scratch.resize(caplen_usize, 0);
        if let Err(e) = tf.read_exact(&mut scratch) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                builder.stats.malformed_count = builder.stats.malformed_count.saturating_add(1);
                break;
            }
            return Err(CoreError::Io(e));
        }
        let ts_us = ts_raw.saturating_sub(BTSNOOP_EPOCH_DELTA);
        let bytes_read = tf.offset;
        let normalized = protocols::normalize_btsnoop_record(datalink, flags, &scratch);
        if !builder.process_packet(
            normalized.as_ref(),
            link_type,
            caplen,
            origlen,
            file_offset,
            Some(ts_us),
            bytes_read,
            Some(is_recv),
        ) {
            break;
        }
        builder.btsnoop_flags.push(flags);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FilterError;
    use crate::filter::filter_packets;
    use crate::model::ReassemblyConfig;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempCapture {
        path: PathBuf,
    }

    impl TempCapture {
        fn new(tag: &str, bytes: &[u8]) -> Self {
            let name = format!(
                "futilewire_core_{}_{}_{}.bin",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::SeqCst),
                tag
            );
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, bytes).expect("write temp capture");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempCapture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn push_u16(buf: &mut Vec<u8>, v: u16, le: bool) {
        if le {
            buf.extend_from_slice(&v.to_le_bytes());
        } else {
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32, le: bool) {
        if le {
            buf.extend_from_slice(&v.to_le_bytes());
        } else {
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn eth_header(ethertype: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        b.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        b.extend_from_slice(&ethertype.to_be_bytes());
        b
    }

    fn ipv4_header(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        total_len: u16,
        id: u16,
        flags_frag: u16,
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(20);
        b.push(0x45);
        b.push(0);
        b.extend_from_slice(&total_len.to_be_bytes());
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&flags_frag.to_be_bytes());
        b.push(64);
        b.push(proto);
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&src);
        b.extend_from_slice(&dst);
        b
    }

    fn ipv4_tcp_frame(
        payload: &[u8],
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut frame = eth_header(0x0800);
        let total_len = (20 + 20 + payload.len()) as u16;
        frame.extend_from_slice(&ipv4_header(src, dst, 6, total_len, 1, 0x4000));
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend_from_slice(&0xffffu16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4_udp_frame(
        payload: &[u8],
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
    ) -> Vec<u8> {
        let mut frame = eth_header(0x0800);
        let udp_len = (8 + payload.len()) as u16;
        let total_len = (20 + 8 + payload.len()) as u16;
        frame.extend_from_slice(&ipv4_header(src, dst, 17, total_len, 2, 0));
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4_icmp_frame(payload: &[u8], src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut frame = eth_header(0x0800);
        let total_len = (20 + payload.len()) as u16;
        frame.extend_from_slice(&ipv4_header(src, dst, 1, total_len, 3, 0));
        frame.extend_from_slice(payload);
        frame
    }

    fn arp_frame() -> Vec<u8> {
        let mut frame = eth_header(0x0806);
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(6);
        frame.push(4);
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[10, 0, 0, 1]);
        frame.extend_from_slice(&[0x00; 6]);
        frame.extend_from_slice(&[10, 0, 0, 2]);
        frame
    }

    fn dns_query_message(name: &str) -> Vec<u8> {
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg
    }

    fn tls_client_hello(sni: &str, alpn: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let mut name_entry = Vec::new();
        name_entry.push(0u8);
        name_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        name_entry.extend_from_slice(sni.as_bytes());
        sni_ext.extend_from_slice(&(name_entry.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(&name_entry);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut alpn_list = Vec::new();
        alpn_list.push(alpn.len() as u8);
        alpn_list.extend_from_slice(alpn.as_bytes());
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&alpn_list);
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);

        let mut ch = Vec::new();
        ch.extend_from_slice(&0x0303u16.to_be_bytes());
        ch.extend_from_slice(&[0u8; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&0x1301u16.to_be_bytes());
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);
        let mut hs = Vec::new();
        hs.push(0x01);
        hs.extend_from_slice(&[
            (ch.len() >> 16) as u8,
            (ch.len() >> 8) as u8,
            ch.len() as u8,
        ]);
        hs.extend_from_slice(&ch);
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn build_pcap(
        le: bool,
        nanos: bool,
        link_type: u32,
        packets: &[(i64, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let magic = match (le, nanos) {
            (true, false) => PCAP_MAGIC_LE_US,
            (false, false) => PCAP_MAGIC_BE_US,
            (true, true) => PCAP_MAGIC_LE_NS,
            (false, true) => PCAP_MAGIC_BE_NS,
        };
        out.extend_from_slice(&magic);
        push_u16(&mut out, 2, le);
        push_u16(&mut out, 4, le);
        push_u32(&mut out, 0, le);
        push_u32(&mut out, 0, le);
        push_u32(&mut out, 65535, le);
        push_u32(&mut out, link_type, le);
        for (ts_us, origlen, data) in packets {
            let sec = (*ts_us / 1_000_000) as u32;
            let usec = (*ts_us % 1_000_000) as u32;
            let sub = if nanos { usec * 1000 } else { usec };
            push_u32(&mut out, sec, le);
            push_u32(&mut out, sub, le);
            push_u32(&mut out, data.len() as u32, le);
            push_u32(&mut out, *origlen, le);
            out.extend_from_slice(data);
        }
        out
    }

    fn pcapng_shb(le: bool) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, 0x0a0d_0d0a, le);
        push_u32(&mut out, 28, le);
        if le {
            out.extend_from_slice(&[0x4d, 0x3c, 0x2b, 0x1a]);
        } else {
            out.extend_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d]);
        }
        push_u16(&mut out, 1, le);
        push_u16(&mut out, 0, le);
        out.extend_from_slice(&[0xff; 8]);
        push_u32(&mut out, 28, le);
        out
    }

    fn pcapng_block(block_type: u32, body: &[u8], le: bool) -> Vec<u8> {
        let total = (12 + body.len()) as u32;
        let mut out = Vec::new();
        push_u32(&mut out, block_type, le);
        push_u32(&mut out, total, le);
        out.extend_from_slice(body);
        push_u32(&mut out, total, le);
        out
    }

    fn pcapng_idb(le: bool, link_type: u16, snaplen: u32, tsresol: Option<u8>) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, link_type, le);
        push_u16(&mut body, 0, le);
        push_u32(&mut body, snaplen, le);
        if let Some(res) = tsresol {
            push_u16(&mut body, 9, le);
            push_u16(&mut body, 1, le);
            body.push(res);
            body.extend_from_slice(&[0, 0, 0]);
            push_u16(&mut body, 0, le);
            push_u16(&mut body, 0, le);
        }
        pcapng_block(1, &body, le)
    }

    fn pcapng_epb(le: bool, iface: u32, ticks: u64, data: &[u8], origlen: u32) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, iface, le);
        push_u32(&mut body, (ticks >> 32) as u32, le);
        push_u32(&mut body, ticks as u32, le);
        push_u32(&mut body, data.len() as u32, le);
        push_u32(&mut body, origlen, le);
        body.extend_from_slice(data);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        pcapng_block(6, &body, le)
    }

    fn pcapng_dsb(le: bool, secret_type: u32, secret: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, secret_type, le);
        push_u32(&mut body, secret.len() as u32, le);
        body.extend_from_slice(secret);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        pcapng_block(10, &body, le)
    }

    fn pcapng_spb(le: bool, origlen: u32, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, origlen, le);
        body.extend_from_slice(data);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        pcapng_block(3, &body, le)
    }

    fn build_btsnoop(records: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BTSNOOP_MAGIC);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&1002u32.to_be_bytes());
        for (raw_ts, data) in records {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&raw_ts.to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn ipv4_fragment_frame(
        src: [u8; 4],
        dst: [u8; 4],
        id: u16,
        proto: u8,
        offset_bytes: usize,
        mf: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = eth_header(0x0800);
        let total_len = (20 + payload.len()) as u16;
        let mut flags_frag = ((offset_bytes / 8) as u16) & 0x1fff;
        if mf {
            flags_frag |= 0x2000;
        }
        frame.extend_from_slice(&ipv4_header(src, dst, proto, total_len, id, flags_frag));
        frame.extend_from_slice(payload);
        frame
    }

    #[allow(clippy::type_complexity)]
    fn sample_frames() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let http_req_payload =
            b"GET /flag HTTP/1.1\r\nHost: ctf.local\r\nUser-Agent: test\r\n\r\n".to_vec();
        let http_resp_payload =
            b"HTTP/1.1 200 OK\r\nHost: ctf.local\r\nContent-Length: 2\r\n\r\nOK".to_vec();
        let dns_payload = dns_query_message("example.com");
        let tls_payload = tls_client_hello("secure.example", "h2");
        let frames = (
            ipv4_tcp_frame(
                &http_req_payload,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50000,
                80,
                1000,
                0x18,
            ),
            ipv4_tcp_frame(
                &http_resp_payload,
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                50000,
                2000,
                0x11,
            ),
            ipv4_udp_frame(&dns_payload, [10, 0, 0, 1], [8, 8, 8, 8], 53000, 53),
            ipv4_tcp_frame(
                &tls_payload,
                [10, 0, 0, 1],
                [10, 0, 0, 3],
                50001,
                443,
                3000,
                0x02,
            ),
            ipv4_tcp_frame(
                b"USER anonymous\r\n",
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50002,
                21,
                4000,
                0x18,
            ),
            ipv4_tcp_frame(
                b"EHLO scan.local\r\n",
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50003,
                25,
                5000,
                0x18,
            ),
        );
        (frames.0, frames.1, frames.2, frames.3, frames.4, frames.5)
    }

    #[test]
    fn indexes_pcap_le_and_supports_detail_follow_and_filters() {
        let (http_req, http_resp, dns, tls, ftp, smtp) = sample_frames();
        let http_req_payload = b"GET /flag HTTP/1.1\r\nHost: ctf.local\r\nUser-Agent: test\r\n\r\n";
        let http_resp_payload =
            b"HTTP/1.1 200 OK\r\nHost: ctf.local\r\nContent-Length: 2\r\n\r\nOK";
        let dns_payload = dns_query_message("example.com");
        let icmp = ipv4_icmp_frame(&[8, 0, 0, 0, 0, 1, 0, 1], [10, 0, 0, 1], [10, 0, 0, 4]);
        let arp = arp_frame();
        let all_frames = [
            http_req.clone(),
            http_resp.clone(),
            dns.clone(),
            tls.clone(),
            ftp.clone(),
            smtp.clone(),
            icmp.clone(),
            arp.clone(),
        ];
        let base = 1_700_000_000_000_000i64;
        let packets: Vec<(i64, u32, Vec<u8>)> = all_frames
            .iter()
            .enumerate()
            .map(|(i, f)| (base + (i as i64) * 1_000_000, f.len() as u32, f.clone()))
            .collect();
        let pcap = build_pcap(true, false, 1, &packets);
        let temp = TempCapture::new("le", &pcap);

        let config = ReassemblyConfig::default();
        let mut progress = Vec::new();
        let index = index_capture(temp.path(), &config, |p| progress.push(p)).unwrap();

        assert_eq!(index.format, CaptureFormat::Pcap);
        assert_eq!(index.base_ts_us, base);
        assert_eq!(index.packets.len(), 8);
        assert_eq!(index.stats.packet_count, 8);
        assert_eq!(index.stats.file_size, pcap.len() as u64);
        assert_eq!(index.stats.malformed_count, 0);
        assert_eq!(index.stats.truncated_count, 0);
        assert_eq!(index.stats.duration_ms, 7_000);
        assert!(!progress.is_empty());
        assert_eq!(progress.last().unwrap().bytes_read, pcap.len() as u64);
        assert_eq!(progress.last().unwrap().packets_indexed, 8);

        for (i, frame) in all_frames.iter().enumerate() {
            assert_eq!(&index.read_packet_bytes(i).unwrap(), frame);
            assert_eq!(index.packets[i].caplen as usize, frame.len());
            assert_eq!(index.packets[i].ts_rel_us, (i as i64) * 1_000_000);
        }
        assert!(index.read_packet_bytes(99).is_err());

        assert!(index.packets[0].proto_flags & proto::HTTP != 0);
        assert!(index.packets[0].proto_flags & proto::TCP != 0);
        assert!(index.packets[0].proto_flags & proto::IPV4 != 0);
        assert!(index.packets[2].proto_flags & proto::DNS != 0);
        assert!(index.packets[3].proto_flags & proto::TLS != 0);
        assert!(index.packets[4].proto_flags & proto::FTP != 0);
        assert!(index.packets[5].proto_flags & proto::SMTP != 0);
        assert!(index.packets[6].proto_flags & proto::ICMP != 0);
        assert!(index.packets[7].proto_flags & proto::ARP != 0);

        let meta0 = index.meta.get(&0).unwrap();
        assert_eq!(meta0.http_method.as_deref(), Some("GET"));
        assert_eq!(meta0.http_uri.as_deref(), Some("/flag"));
        assert_eq!(meta0.http_host.as_deref(), Some("ctf.local"));
        assert!(!meta0.is_b2a);
        let meta1 = index.meta.get(&1).unwrap();
        assert_eq!(meta1.http_status, Some(200));
        assert!(meta1.is_b2a);
        assert_eq!(
            index.meta.get(&2).unwrap().dns_qname.as_deref(),
            Some("example.com")
        );
        assert_eq!(
            index.meta.get(&3).unwrap().tls_sni.as_deref(),
            Some("secure.example")
        );
        assert_eq!(index.meta.get(&3).unwrap().tls_alpn.as_deref(), Some("h2"));

        assert_eq!(index.streams.len(), 5);
        assert_eq!(index.packets[0].stream_id, 0);
        assert_eq!(index.packets[1].stream_id, 0);
        assert_eq!(index.packets[4].stream_id, 3);
        assert_eq!(index.packets[6].stream_id, NO_STREAM);
        assert_eq!(index.streams[0].packet_count, 2);
        assert_eq!(index.streams[0].first_pkt, 0);
        assert_eq!(index.streams[0].last_pkt, 1);
        assert_eq!(index.streams[0].bytes_a2b, http_req_payload.len() as u64);
        assert_eq!(index.streams[0].bytes_b2a, http_resp_payload.len() as u64);
        assert_eq!(index.streams[0].app_proto.as_deref(), Some("HTTP"));
        assert_eq!(index.streams[1].app_proto.as_deref(), Some("DNS"));

        let detail = index.read_packet_detail(0).unwrap();
        assert_eq!(detail.frame_number, 1);
        assert_eq!(detail.timestamp_us, base);
        assert_eq!(detail.proto_label, "HTTP");
        assert_eq!(detail.stream_id, Some(0));
        assert_eq!(detail.raw, http_req);
        assert_eq!(
            detail
                .layers
                .iter()
                .map(|l| l.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Frame", "Ethernet II", "IPv4", "TCP", "HTTP"]
        );
        assert!(detail.summary.contains("GET /flag"));
        assert_eq!(index.packet_protocol_label(2), "DNS");
        assert_eq!(index.packet_protocol_label(3), "TLS");
        assert_eq!(index.packet_summary(0), "HTTP GET /flag");
        assert_eq!(
            index.packet_endpoints(0),
            ("10.0.0.1".to_string(), "10.0.0.2".to_string())
        );

        let payload = index.follow_stream(0, 4096).unwrap();
        assert!(!payload.truncated);
        assert_eq!(payload.segments.len(), 2);
        assert!(!payload.segments[0].is_b2a);
        assert_eq!(payload.segments[0].data, http_req_payload);
        assert!(payload.segments[1].is_b2a);
        assert_eq!(payload.segments[1].data, http_resp_payload);

        let clipped = index.follow_stream(0, 5).unwrap();
        assert!(clipped.truncated);
        let clipped_len: usize = clipped.segments.iter().map(|s| s.data.len()).sum();
        assert_eq!(clipped_len, 5);

        let udp_payload = index.follow_stream(1, 4096).unwrap();
        assert_eq!(udp_payload.segments.len(), 1);
        assert_eq!(udp_payload.segments[0].data, dns_payload);
        assert!(index.follow_stream(77, 100).is_err());

        assert_eq!(
            filter_packets(&index, "").unwrap(),
            vec![0, 1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(filter_packets(&index, "http").unwrap(), vec![0, 1]);
        assert_eq!(
            filter_packets(&index, "http.request.method == \"GET\"").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "http.request.uri contains \"/flag\"").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "http.request.method matches \"^G.T$\"").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "http.request.method in {\"POST\", \"GET\"}").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(
                &index,
                "http.response.code >= 200 && http.response.code < 300"
            )
            .unwrap(),
            vec![1]
        );
        assert_eq!(
            filter_packets(&index, "http.host == \"ctf.local\"").unwrap(),
            vec![0, 1]
        );
        assert_eq!(
            filter_packets(&index, "dns && dns.qry.name == \"example.com\"").unwrap(),
            vec![2]
        );
        assert_eq!(
            filter_packets(
                &index,
                "tls.handshake.extensions_server_name == \"secure.example\""
            )
            .unwrap(),
            vec![3]
        );
        assert_eq!(filter_packets(&index, "tcp.port == 443").unwrap(), vec![3]);
        assert_eq!(
            filter_packets(&index, "tcp.flags.syn == 1").unwrap(),
            vec![3]
        );
        assert_eq!(
            filter_packets(&index, "tcp.flags.fin == 1").unwrap(),
            vec![1]
        );
        assert_eq!(
            filter_packets(&index, "tcp.flags.ack == 1").unwrap(),
            vec![0, 1, 4, 5]
        );
        assert_eq!(filter_packets(&index, "udp.port == 53").unwrap(), vec![2]);
        assert_eq!(
            filter_packets(&index, "tcp.stream == 0").unwrap(),
            vec![0, 1]
        );
        assert_eq!(filter_packets(&index, "udp.stream == 0").unwrap(), vec![2]);
        assert_eq!(filter_packets(&index, "ftp").unwrap(), vec![4]);
        assert_eq!(filter_packets(&index, "smtp").unwrap(), vec![5]);
        assert_eq!(filter_packets(&index, "icmp").unwrap(), vec![6]);
        assert_eq!(filter_packets(&index, "arp").unwrap(), vec![7]);
        assert_eq!(
            filter_packets(&index, "ip.addr == 8.8.8.8").unwrap(),
            vec![2]
        );
        assert_eq!(
            filter_packets(&index, "ip.src == 10.0.0.1 && tcp.dstport in {21, 25}").unwrap(),
            vec![4, 5]
        );
        assert_eq!(filter_packets(&index, "!(tcp || udp)").unwrap(), vec![6, 7]);
        assert_eq!(
            filter_packets(&index, "frame.number == 1 || frame.number == 8").unwrap(),
            vec![0, 7]
        );
        assert_eq!(
            filter_packets(&index, "frame.len > 0").unwrap(),
            vec![0, 1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            filter_packets(&index, "smb2.filename == \"x\"").unwrap_err(),
            FilterError::NeedsTshark("smb2.filename".to_string())
        );
    }

    #[test]
    fn indexes_pcap_be_nanosecond_timestamps() {
        let dns_payload = dns_query_message("be.example");
        let frame1 = ipv4_udp_frame(&dns_payload, [192, 168, 1, 1], [192, 168, 1, 2], 5000, 53);
        let frame2 = ipv4_udp_frame(&dns_payload, [192, 168, 1, 2], [192, 168, 1, 1], 53, 5000);
        let pcap = build_pcap(
            false,
            true,
            1,
            &[
                (100_123_456, frame1.len() as u32, frame1.clone()),
                (101_000_000, frame2.len() as u32, frame2.clone()),
            ],
        );
        let temp = TempCapture::new("be", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.format, CaptureFormat::Pcap);
        assert_eq!(index.packets.len(), 2);
        assert_eq!(index.base_ts_us, 100_123_456);
        assert_eq!(index.packets[0].ts_rel_us, 0);
        assert_eq!(index.packets[1].ts_rel_us, 876_544);
        assert_eq!(index.read_packet_bytes(0).unwrap(), frame1);
        assert_eq!(index.read_packet_bytes(1).unwrap(), frame2);
        assert_eq!(index.streams.len(), 1);
        assert_eq!(index.streams[0].packet_count, 2);
        assert_eq!(index.streams[0].bytes_a2b, dns_payload.len() as u64);
    }

    #[test]
    fn indexes_pcapng_multi_section_with_dsb_and_spb() {
        let http_req_payload = b"GET /pcapng HTTP/1.1\r\nHost: ng.local\r\n\r\n".to_vec();
        let http_req = ipv4_tcp_frame(
            &http_req_payload,
            [10, 1, 0, 1],
            [10, 1, 0, 2],
            40000,
            80,
            1,
            0x18,
        );
        let dns_payload = dns_query_message("section2.example");
        let dns_frame = ipv4_udp_frame(&dns_payload, [10, 2, 0, 1], [10, 2, 0, 2], 40001, 53);

        let mut ng = Vec::new();
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, Some(9)));
        let ns_ticks = 1_700_000_000_000_000_000u64;
        ng.extend_from_slice(&pcapng_epb(
            true,
            0,
            ns_ticks,
            &http_req,
            http_req.len() as u32,
        ));
        let secret = b"CLIENT_HANDSHAKE_TRAFFIC_SECRET 00 11\n";
        ng.extend_from_slice(&pcapng_dsb(true, 1, secret));
        // Second section, big-endian, default microsecond resolution.
        ng.extend_from_slice(&pcapng_shb(false));
        ng.extend_from_slice(&pcapng_idb(false, 1, 65535, None));
        ng.extend_from_slice(&pcapng_epb(
            false,
            0,
            1_700_000_001_500_000,
            &dns_frame,
            dns_frame.len() as u32,
        ));
        // Third SPB-only section (little-endian).
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
        ng.extend_from_slice(&pcapng_spb(true, http_req.len() as u32, &http_req));
        let temp = TempCapture::new("ng", &ng);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();

        assert_eq!(index.format, CaptureFormat::PcapNg);
        assert_eq!(index.packets.len(), 3);
        assert_eq!(index.stats.dsb_count, 1);
        assert_eq!(index.stats.pcapng_dsb_count, 1);
        assert_eq!(index.stats.tls_dsb_count, 0);
        assert!(
            index.secrets.is_empty(),
            "raw DSB secret bytes must not be buffered in memory"
        );
        assert_eq!(index.base_ts_us, 1_700_000_000_000_000);
        assert_eq!(index.packets[0].ts_rel_us, 0);
        assert_eq!(index.packets[1].ts_rel_us, 1_500_000);
        assert_eq!(index.read_packet_bytes(0).unwrap(), http_req);
        assert_eq!(index.read_packet_bytes(1).unwrap(), dns_frame);
        assert_eq!(index.read_packet_bytes(2).unwrap(), http_req);
        assert!(index.packets[0].proto_flags & proto::HTTP != 0);
        assert!(index.packets[1].proto_flags & proto::DNS != 0);
        assert_eq!(
            index.meta.get(&0).unwrap().http_host.as_deref(),
            Some("ng.local")
        );
        assert_eq!(
            filter_packets(&index, "dns.qry.name == \"section2.example\"").unwrap(),
            vec![1]
        );
    }

    #[test]
    fn tolerates_truncated_pcapng_block() {
        let http_req_payload = b"GET / HTTP/1.1\r\nHost: t\r\n\r\n";
        let frame = ipv4_tcp_frame(
            http_req_payload,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            1,
            80,
            1,
            0x18,
        );
        let mut ng = Vec::new();
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
        ng.extend_from_slice(&pcapng_spb(true, frame.len() as u32, &frame));
        // A truncated trailing block header must not abort the whole file.
        ng.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0xff]);
        let temp = TempCapture::new("ngtrunc", &ng);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.packets.len(), 1);
        assert_eq!(index.read_packet_bytes(0).unwrap(), frame);
        assert!(index.stats.malformed_count >= 1);
    }

    #[test]
    fn indexes_btsnoop_with_epoch_conversion() {
        let payload1 = vec![0x04, 0x0e, 0x04, 0x01, 0x00];
        let payload2 = vec![0x02, 0x01, 0x03, 0x00, 0x00, 0x00];
        let unix_us = 1_700_000_000_000_000i64;
        let raw1 = (unix_us + BTSNOOP_EPOCH_DELTA) as u64;
        let raw2 = (unix_us + BTSNOOP_EPOCH_DELTA + 1_000_000) as u64;
        let bytes = build_btsnoop(&[(raw1, payload1.clone()), (raw2, payload2.clone())]);
        let temp = TempCapture::new("bts", &bytes);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.format, CaptureFormat::Btsnoop);
        assert_eq!(index.packets.len(), 2);
        assert_eq!(index.base_ts_us, unix_us);
        assert_eq!(index.packets[1].ts_rel_us, 1_000_000);
        assert_eq!(index.stats.duration_ms, 1_000);
        assert!(index.stats.has_bluetooth);
        assert_eq!(index.packets[0].link_type, 187);
        assert!(index.packets[0].proto_flags & proto::BLUETOOTH != 0);
        assert_eq!(index.read_packet_bytes(0).unwrap(), payload1);
        assert_eq!(index.read_packet_bytes(1).unwrap(), payload2);
        assert_eq!(index.packet_protocol_label(0), "Bluetooth");
    }

    #[test]
    fn reassembles_ipv4_fragments_during_indexing_and_counts_drops() {
        let dns_payload = dns_query_message("frag.example");
        let mut udp_datagram = Vec::new();
        udp_datagram.extend_from_slice(&53000u16.to_be_bytes());
        udp_datagram.extend_from_slice(&53u16.to_be_bytes());
        udp_datagram.extend_from_slice(&((8 + dns_payload.len()) as u16).to_be_bytes());
        udp_datagram.extend_from_slice(&[0, 0]);
        udp_datagram.extend_from_slice(&dns_payload);
        assert!(udp_datagram.len() > 24);
        let frag1 = ipv4_fragment_frame(
            [10, 9, 0, 1],
            [10, 9, 0, 2],
            7,
            17,
            0,
            true,
            &udp_datagram[..16],
        );
        let frag2 = ipv4_fragment_frame(
            [10, 9, 0, 1],
            [10, 9, 0, 2],
            7,
            17,
            16,
            false,
            &udp_datagram[16..],
        );
        let pcap = build_pcap(
            true,
            false,
            1,
            &[
                (1_000_000, frag1.len() as u32, frag1.clone()),
                (2_000_000, frag2.len() as u32, frag2.clone()),
            ],
        );
        let temp = TempCapture::new("frag", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.packets.len(), 2);
        assert!(index.packets[0].proto_flags & proto::FRAGMENTED != 0);
        assert!(index.packets[1].proto_flags & proto::FRAGMENTED != 0);
        assert!(index.packets[1].proto_flags & proto::UDP != 0);
        assert!(index.packets[1].proto_flags & proto::DNS != 0);
        assert_eq!(index.stats.fragment_drops, 0);
        assert_eq!(
            index.meta.get(&1).unwrap().dns_qname.as_deref(),
            Some("frag.example")
        );
        assert_eq!(index.read_packet_bytes(0).unwrap(), frag1);
        assert_eq!(index.read_packet_bytes(1).unwrap(), frag2);

        let strict_cfg = ReassemblyConfig {
            max_frag_count: 1,
            ..Default::default()
        };
        let limited = index_capture(temp.path(), &strict_cfg, |_| {}).unwrap();
        assert_eq!(limited.stats.fragment_drops, 1);
        assert!(limited.packets[1].proto_flags & proto::UDP == 0);
    }

    #[test]
    fn reports_unsupported_format() {
        let temp = TempCapture::new("bad", b"not a capture file at all");
        let err = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap_err();
        assert!(matches!(err, CoreError::UnsupportedFormat(_)));
    }

    #[test]
    fn fragmented_tcp_follow_and_detail_use_reassembled_payload() {
        let payload = b"GET /frag HTTP/1.1\r\nHost: frag.local\r\n\r\n";
        let mut l4 = Vec::new();
        l4.extend_from_slice(&50000u16.to_be_bytes());
        l4.extend_from_slice(&80u16.to_be_bytes());
        l4.extend_from_slice(&1000u32.to_be_bytes());
        l4.extend_from_slice(&0u32.to_be_bytes());
        l4.push(0x50);
        l4.push(0x18);
        l4.extend_from_slice(&64240u16.to_be_bytes());
        l4.extend_from_slice(&[0, 0, 0, 0]);
        l4.extend_from_slice(payload);
        let split = 24usize;
        let frag1 =
            ipv4_fragment_frame([10, 8, 0, 1], [10, 8, 0, 2], 0x42, 6, 0, true, &l4[..split]);
        let frag2 = ipv4_fragment_frame(
            [10, 8, 0, 1],
            [10, 8, 0, 2],
            0x42,
            6,
            split,
            false,
            &l4[split..],
        );
        let pcap = build_pcap(
            true,
            false,
            1,
            &[
                (1_000_000, frag1.len() as u32, frag1.clone()),
                (2_000_000, frag2.len() as u32, frag2.clone()),
            ],
        );
        let temp = TempCapture::new("tcpreasm", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.streams.len(), 1);
        assert_eq!(index.packets[1].stream_id, 0);
        assert_eq!(index.packets_for_stream(0), &[1]);
        assert!(index.reassembled_frags.contains_key(&1));

        let followed = index.follow_stream(0, 4096).unwrap();
        let mut restored = Vec::new();
        for seg in &followed.segments {
            restored.extend_from_slice(&seg.data);
        }
        assert_eq!(restored, payload);

        let detail = index.read_packet_detail(1).unwrap();
        assert!(
            detail.layers.iter().any(|l| l.name.contains("TCP")),
            "layers={:?}",
            detail.layers.iter().map(|l| &l.name).collect::<Vec<_>>()
        );
        assert!(detail.layers.iter().any(|l| l.name.starts_with("IPv4")));
        assert!(detail.layers.iter().any(|l| l.name.starts_with("Ethernet")));
    }

    #[test]
    fn tcp_flow_splits_on_new_isn_or_after_fin_but_not_syn_retransmit() {
        let syn = |seq: u32, flags: u8| {
            ipv4_tcp_frame(b"", [10, 10, 0, 1], [10, 10, 0, 2], 5000, 80, seq, flags)
        };
        let frames = [
            syn(100, 0x02),
            syn(100, 0x02),
            syn(101, 0x11),
            syn(200, 0x02),
            syn(300, 0x02),
        ];
        let packets: Vec<(i64, u32, Vec<u8>)> = frames
            .iter()
            .enumerate()
            .map(|(i, f)| (1_000_000 + i as i64, f.len() as u32, f.clone()))
            .collect();
        let pcap = build_pcap(true, false, 1, &packets);
        let temp = TempCapture::new("flows", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.streams.len(), 3);
        let ids: Vec<u32> = index.packets.iter().map(|p| p.stream_id).collect();
        assert_eq!(ids, vec![0, 0, 0, 1, 2]);
        assert_eq!(index.packets_for_stream(0), &[0, 1, 2]);
        assert_eq!(index.packets_for_stream(1), &[3]);
        assert_eq!(index.packets_for_stream(2), &[4]);
    }

    #[test]
    fn mixed_spb_and_epb_pcapng_ignores_missing_timestamps() {
        let dns_payload = dns_query_message("mixed.example");
        let frame = ipv4_udp_frame(&dns_payload, [10, 11, 0, 1], [10, 11, 0, 2], 53000, 53);
        let base_ticks = 1_700_000_000_000_000u64;
        let mut ng = Vec::new();
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
        ng.extend_from_slice(&pcapng_epb(true, 0, base_ticks, &frame, frame.len() as u32));
        ng.extend_from_slice(&pcapng_spb(true, frame.len() as u32, &frame));
        ng.extend_from_slice(&pcapng_epb(
            true,
            0,
            base_ticks + 2_000_000,
            &frame,
            frame.len() as u32,
        ));
        let temp = TempCapture::new("mixedts", &ng);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.packets.len(), 3);
        assert_eq!(index.packets[0].ts_rel_us, 0);
        assert_eq!(index.packets[1].ts_rel_us, 0);
        assert_eq!(index.packets[2].ts_rel_us, 2_000_000);
        assert_eq!(index.stats.duration_ms, 2_000);
        assert_eq!(index.stats.no_ts_count, 1);
        assert!(index.packet_has_timestamp(0));
        assert!(!index.packet_has_timestamp(1));
        assert!(index.packet_has_timestamp(2));
        let spb_detail = index.read_packet_detail(1).unwrap();
        assert_eq!(spb_detail.timestamp_us, 0);
    }

    #[test]
    fn filter_fast_path_works_without_capture_file_io() {
        let http_payload = b"GET /fast HTTP/1.1\r\nHost: fast.local\r\n\r\n";
        let http_frame = ipv4_tcp_frame(
            http_payload,
            [10, 7, 0, 1],
            [10, 7, 0, 2],
            51000,
            80,
            1,
            0x18,
        );
        let dns_payload = dns_query_message("fast.example");
        let dns_frame = ipv4_udp_frame(&dns_payload, [10, 7, 0, 1], [8, 8, 8, 8], 52000, 53);
        let icmp_frame = ipv4_icmp_frame(&[8, 0, 0, 0, 0, 1, 0, 1], [10, 7, 0, 9], [10, 7, 0, 10]);
        let pcap = build_pcap(
            true,
            false,
            1,
            &[
                (1_000_000, http_frame.len() as u32, http_frame),
                (2_000_000, dns_frame.len() as u32, dns_frame),
                (3_000_000, icmp_frame.len() as u32, icmp_frame),
            ],
        );
        let temp = TempCapture::new("fastpath", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        std::fs::remove_file(temp.path()).unwrap();
        assert!(!index.path.exists());

        assert_eq!(
            filter_packets(&index, "http.request.method == \"GET\"").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "http.request.uri contains \"/fast\"").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "dns.qry.name == \"fast.example\"").unwrap(),
            vec![1]
        );
        assert_eq!(filter_packets(&index, "tcp.port == 80").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "udp.port == 53").unwrap(), vec![1]);
        assert_eq!(
            filter_packets(&index, "ip.src == 10.7.0.1").unwrap(),
            vec![0, 1]
        );
        assert_eq!(
            filter_packets(&index, "ip.src == 10.7.0.9").unwrap(),
            vec![2]
        );
        assert_eq!(filter_packets(&index, "icmp").unwrap(), vec![2]);
    }

    #[test]
    fn pcapng_dsb_counts_tlsk_le_and_be_and_skips_malformed() {
        let mut ng = Vec::new();
        // Little-endian section: 1 TLSK DSB + 1 non-TLS DSB + 1 malformed DSB (secret_len > body)
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
        ng.extend_from_slice(&pcapng_dsb(
            true,
            crate::tls::PCAPNG_DSB_TYPE_TLSK,
            b"CLIENT_RANDOM 00 11\n",
        ));
        ng.extend_from_slice(&pcapng_dsb(true, 0x5747_4b4c, b"wg-dummy"));
        // Malformed DSB declaring secret_len = 256 inside an 8-byte body
        let mut bad_body = Vec::new();
        bad_body.extend_from_slice(&crate::tls::PCAPNG_DSB_TYPE_TLSK.to_le_bytes());
        bad_body.extend_from_slice(&256u32.to_le_bytes());
        let bad_total = (bad_body.len() + 12) as u32;
        ng.extend_from_slice(&10u32.to_le_bytes());
        ng.extend_from_slice(&bad_total.to_le_bytes());
        ng.extend_from_slice(&bad_body);
        ng.extend_from_slice(&bad_total.to_le_bytes());

        // Big-endian section: 1 TLSK DSB
        ng.extend_from_slice(&pcapng_shb(false));
        ng.extend_from_slice(&pcapng_idb(false, 1, 65535, None));
        ng.extend_from_slice(&pcapng_dsb(
            false,
            crate::tls::PCAPNG_DSB_TYPE_TLSK,
            b"SERVER_HANDSHAKE_TRAFFIC_SECRET 22 33\n",
        ));

        let temp = TempCapture::new("dsb_tlsk", &ng);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.stats.pcapng_dsb_count, 3);
        assert_eq!(index.stats.tls_dsb_count, 2);
        assert_eq!(index.stats.dsb_count, 3);
        assert!(index.stats.malformed_count >= 1);
        assert!(index.secrets.is_empty());
    }

    #[test]
    fn pcapng_dsb_unaligned_total_len_rejected_as_malformed() {
        let mut ng = Vec::new();
        ng.extend_from_slice(&pcapng_shb(true));
        ng.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
        // Unaligned DSB (total_len = 21, not a multiple of 4).
        let unaligned_total = 21u32;
        ng.extend_from_slice(&10u32.to_le_bytes());
        ng.extend_from_slice(&unaligned_total.to_le_bytes());
        ng.extend_from_slice(&crate::tls::PCAPNG_DSB_TYPE_TLSK.to_le_bytes());
        ng.extend_from_slice(&1u32.to_le_bytes());
        ng.push(b'x');
        ng.extend_from_slice(&unaligned_total.to_le_bytes());

        let temp = TempCapture::new("dsb_unaligned", &ng);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.stats.pcapng_dsb_count, 0);
        assert_eq!(index.stats.tls_dsb_count, 0);
        assert!(index.stats.malformed_count >= 1);
    }

    #[test]
    fn sll_wrapped_can_frame_gets_can_protocol_label() {
        let mut sll = vec![0u8; 16];
        sll[14] = 0x00;
        sll[15] = 0x0c;
        sll.extend_from_slice(&0x123u32.to_be_bytes());
        sll.push(4);
        sll.extend_from_slice(&[0, 0, 0]);
        sll.extend_from_slice(&[1, 2, 3, 4]);
        let pcap = build_pcap(
            true,
            false,
            linktype::LINUX_SLL as u32,
            &[(1_000_000, sll.len() as u32, sll)],
        );
        let temp = TempCapture::new("sll_can", &pcap);
        let index = index_capture(temp.path(), &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(index.packets.len(), 1);
        assert!(index.stats.has_can);
        assert!(index.packet_is_can(0));
        assert_eq!(index.packet_protocol_label(0), "CAN");
    }

    #[test]
    fn pcapng_high_precision_timestamp_conversion() {
        let binary = PcapNgInterface {
            binary_res: true,
            tsresol: 64,
            ..PcapNgInterface::default()
        };
        assert_eq!(binary.convert_ts(1u64 << 60), 62_500);

        let decimal = PcapNgInterface {
            binary_res: false,
            tsresol: 20,
            ..PcapNgInterface::default()
        };
        assert_eq!(decimal.convert_ts(1_000_000_000_000_000_000), 10_000);

        let decimal_max = PcapNgInterface {
            binary_res: false,
            tsresol: 38,
            ..PcapNgInterface::default()
        };
        assert_eq!(decimal_max.convert_ts(u64::MAX), 0);

        let decimal_too_large = PcapNgInterface {
            binary_res: false,
            tsresol: 39,
            ..PcapNgInterface::default()
        };
        assert_eq!(decimal_too_large.convert_ts(u64::MAX), 0);
    }

    #[test]
    fn index_packet_cap_truncates_with_warning() {
        let packets: Vec<(i64, u32, Vec<u8>)> = (0..10)
            .map(|i| (1_000_000 + i * 1000, 0, Vec::new()))
            .collect();
        let pcap = build_pcap(true, false, 1, &packets);
        let temp = TempCapture::new("packet_cap", &pcap);
        let cfg = ReassemblyConfig {
            max_global_bytes: 64 * 5,
            ..Default::default()
        };
        let index = index_capture(temp.path(), &cfg, |_| {}).unwrap();
        assert_eq!(index.packets.len(), 5);
        assert_eq!(index.stats.packet_count, 5);
        assert!(
            index
                .stats
                .warnings
                .iter()
                .any(|w| w.contains("上限") && w.contains("截断")),
            "warnings: {:?}",
            index.stats.warnings
        );
    }
}
