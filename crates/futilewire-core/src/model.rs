//! Core data model: compact packet index records, stream summaries, and details.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::protocols;
use crate::reassembly::TcpStreamAssembler;

/// Protocol bit flags stored in [`PacketRecord::proto_flags`].
pub mod proto {
    pub const IPV4: u16 = 1 << 0;
    pub const IPV6: u16 = 1 << 1;
    pub const TCP: u16 = 1 << 2;
    pub const UDP: u16 = 1 << 3;
    pub const ICMP: u16 = 1 << 4;
    pub const HTTP: u16 = 1 << 5;
    pub const DNS: u16 = 1 << 6;
    pub const TLS: u16 = 1 << 7;
    pub const FTP: u16 = 1 << 8;
    pub const SMTP: u16 = 1 << 9;
    pub const ARP: u16 = 1 << 10;
    pub const TRUNCATED: u16 = 1 << 11;
    pub const FRAGMENTED: u16 = 1 << 12;
    pub const MALFORMED: u16 = 1 << 13;
    pub const WIRELESS_80211: u16 = 1 << 14;
    pub const BLUETOOTH: u16 = 1 << 15;
}

/// Standard libpcap / tcpdump.org LINKTYPE constants used across core parsers.
pub mod linktype {
    /// Standard raw IP (no link-layer header).
    pub const RAW_IP: u16 = 101;
    /// Standard raw IPv4 (no link-layer header).
    pub const IPV4: u16 = 228;
    /// Standard raw IPv6 (no link-layer header).
    pub const IPV6: u16 = 229;
    pub const IEEE802_11: u16 = 105;
    pub const IEEE802_11_RADIOTAP: u16 = 127;
    /// Unencapsulated H4 Bluetooth HCI UART (no 4-byte direction pseudo-header).
    pub const BLUETOOTH_HCI_H4: u16 = 187;
    /// H4 Bluetooth HCI UART with 4-byte big-endian direction pseudo-header.
    pub const BLUETOOTH_HCI_H4_WITH_PHDR: u16 = 201;
    /// Bluetooth Low Energy Link Layer (without pseudo-header).
    pub const BLUETOOTH_LE_LL: u16 = 251;
    /// Bluetooth Linux Monitor (4-byte big-endian adapter_id + opcode header).
    pub const BLUETOOTH_LINUX_MONITOR: u16 = 254;

    pub fn is_bluetooth(lt: u16) -> bool {
        matches!(
            lt,
            BLUETOOTH_HCI_H4
                | BLUETOOTH_HCI_H4_WITH_PHDR
                | BLUETOOTH_LE_LL
                | BLUETOOTH_LINUX_MONITOR
        )
    }

    pub fn is_wireless_80211(lt: u16) -> bool {
        matches!(lt, IEEE802_11 | IEEE802_11_RADIOTAP)
    }
}

/// Sentinel used in [`PacketRecord::stream_id`] when a packet belongs to no stream.
pub const NO_STREAM: u32 = u32::MAX;

/// Compact, fixed-size per-packet index entry. Must stay exactly 32 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRecord {
    /// Absolute byte offset of the captured packet payload in the capture file.
    pub file_offset: u64,
    /// Packet timestamp relative to [`CaptureIndex::base_ts_us`], in microseconds.
    pub ts_rel_us: i64,
    /// Captured length in bytes.
    pub caplen: u32,
    /// Original length on the wire in bytes.
    pub origlen: u32,
    /// Bidirectional stream id, or [`NO_STREAM`] (`u32::MAX`).
    pub stream_id: u32,
    /// Bitmask of protocol flags from [`proto`].
    pub proto_flags: u16,
    /// Capture link-layer type (DLT / LINKTYPE).
    pub link_type: u16,
}

/// Supported capture file container formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureFormat {
    Pcap,
    PcapNg,
    Btsnoop,
}

/// Transport-layer protocol classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// Global capture statistics.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureStats {
    pub file_size: u64,
    pub packet_count: u64,
    pub malformed_count: u64,
    pub truncated_count: u64,
    pub fragment_drops: u64,
    #[serde(default)]
    pub frag_cache_dropped: u64,
    #[serde(default)]
    pub non_stream_endpoints_dropped: u64,
    #[serde(default)]
    pub streams_dropped: u64,
    #[serde(default)]
    pub meta_dropped: u64,
    #[serde(default)]
    pub unsupported_linktype_count: u64,
    pub dsb_count: u64,
    #[serde(default)]
    pub pcapng_dsb_count: u64,
    #[serde(default)]
    pub tls_dsb_count: u64,
    pub has_wireless: bool,
    pub has_bluetooth: bool,
    pub duration_ms: u64,
    #[serde(default)]
    pub no_ts_count: u64,
}

/// Sparse metadata attached to application-relevant packets.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PacketMeta {
    pub summary: String,
    pub http_method: Option<String>,
    pub http_uri: Option<String>,
    pub http_host: Option<String>,
    pub http_status: Option<u16>,
    pub dns_qname: Option<String>,
    pub tls_sni: Option<String>,
    pub tls_alpn: Option<String>,
    #[serde(default)]
    pub tls_ja3: Option<String>,
    #[serde(default)]
    pub tls_ja3s: Option<String>,
    pub tcp_flags: u8,
    pub is_b2a: bool,
}

/// Summary of a bidirectional transport stream.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StreamSummary {
    pub id: u32,
    #[serde(default)]
    pub proto_stream_ord: u32,
    pub proto: TransportProto,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub packet_count: u32,
    pub bytes_a2b: u64,
    pub bytes_b2a: u64,
    pub first_pkt: u32,
    pub last_pkt: u32,
    pub truncated: bool,
    pub app_proto: Option<String>,
}

/// Bounded reassembly configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassemblyConfig {
    pub max_stream_bytes: usize,
    pub max_global_bytes: usize,
    pub max_packet_bytes: usize,
    pub max_frag_count: usize,
    pub max_frag_bytes: usize,
    pub frag_timeout_us: i64,
}

impl Default for ReassemblyConfig {
    fn default() -> Self {
        Self {
            max_stream_bytes: 32 * 1024 * 1024,
            max_global_bytes: 512 * 1024 * 1024,
            max_packet_bytes: 16 * 1024 * 1024,
            max_frag_count: 16,
            max_frag_bytes: 1024 * 1024,
            frag_timeout_us: 30_000_000,
        }
    }
}

/// Decryption secret collected from a PCAPNG Decryption Secrets Block (DSB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionSecret {
    pub secret_type: u32,
    pub data: Vec<u8>,
}

/// Progress callback payload emitted while indexing a capture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexProgress {
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub packets_indexed: u64,
}

/// A decoded protocol layer with ordered display fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketLayer {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

/// Full on-demand packet details.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketDetail {
    pub frame_number: u32,
    pub timestamp_us: i64,
    pub caplen: u32,
    pub origlen: u32,
    pub stream_id: Option<u32>,
    pub proto_label: String,
    pub summary: String,
    pub layers: Vec<PacketLayer>,
    pub raw: Vec<u8>,
}

/// One direction-tagged contiguous segment of a followed stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSegment {
    pub is_b2a: bool,
    pub data: Vec<u8>,
}

/// Reassembled payload for a followed stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamPayload {
    pub stream_id: u32,
    pub segments: Vec<StreamSegment>,
    pub truncated: bool,
}

/// Complete in-memory index for one capture file.
#[derive(Clone, Debug)]
pub struct CaptureIndex {
    pub path: PathBuf,
    pub format: CaptureFormat,
    pub base_ts_us: i64,
    pub packets: Vec<PacketRecord>,
    /// Packed 1-bit-per-packet direction bitset (1 = B→A relative to [`StreamSummary`]).
    pub dir_b2a: Vec<u8>,
    pub streams: Vec<StreamSummary>,
    pub meta: HashMap<u32, PacketMeta>,
    pub secrets: Vec<DecryptionSecret>,
    pub stats: CaptureStats,
    /// Packet indices belonging to each stream, indexed by `stream_id`.
    pub stream_packets: Vec<Vec<u32>>,
    /// Packed 1-bit-per-packet timestamp-missing bitset (1 = no timestamp).
    pub ts_missing: Vec<u8>,
    /// Completed IPv4 fragment reassembly payloads by completing packet index.
    pub reassembled_frags: HashMap<u32, (u8, Vec<u8>)>,
    /// Endpoints for packets without a stream, bounded to 200_000 entries.
    pub non_stream_endpoints: HashMap<u32, (IpAddr, IpAddr)>,
    /// Compact 1-byte-per-packet TCP flags cache for zero-I/O filtering (N-15b).
    pub tcp_flags_per_pkt: Vec<u8>,
    /// Original btsnoop datalink type (1001/1002/2001) when `format == CaptureFormat::Btsnoop`.
    pub btsnoop_datalink: u32,
    /// Per-packet btsnoop record flags (empty for non-btsnoop captures).
    pub btsnoop_flags: Vec<u32>,
    pub max_global_bytes: usize,
}

impl CaptureIndex {
    /// Read payload bytes using an already-open read-only file handle.
    pub(crate) fn read_packet_bytes_from(
        &self,
        file: &mut std::fs::File,
        index: usize,
    ) -> Result<Vec<u8>, CoreError> {
        use std::io::{Read, Seek, SeekFrom};

        let rec = self
            .packets
            .get(index)
            .ok_or(CoreError::OutOfBounds(index))?;
        file.seek(SeekFrom::Start(rec.file_offset))?;
        let mut buf = vec![0u8; rec.caplen as usize];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Read the original captured payload bytes for a packet, strictly read-only.
    pub fn read_packet_bytes(&self, index: usize) -> Result<Vec<u8>, CoreError> {
        let mut file = std::fs::File::open(&self.path)?;
        self.read_packet_bytes_from(&mut file, index)
    }

    /// Decode a packet on demand using the shared protocol parser.
    pub fn read_packet_detail(&self, index: usize) -> Result<PacketDetail, CoreError> {
        let rec = *self
            .packets
            .get(index)
            .ok_or(CoreError::OutOfBounds(index))?;
        let raw = self.read_packet_bytes(index)?;
        let raw_for_parse = self.normalize_btsnoop_bytes(index, &rec, &raw);
        let mut parsed = protocols::parse_packet(raw_for_parse.as_ref(), rec.link_type);
        let mut reassembled_layers = Vec::new();
        if let Some((proto_num, full)) = self.reassembled_frags.get(&(index as u32)) {
            let original_layer_count = parsed.layers.len();
            protocols::reparse_reassembled(&mut parsed, *proto_num, full);
            reassembled_layers = parsed.layers.drain(original_layer_count..).collect();
            for layer in &mut reassembled_layers {
                layer.name = format!("{} [已重组分片]", layer.name);
            }
        }

        let mut layers = Vec::with_capacity(parsed.layers.len() + reassembled_layers.len() + 1);

        let mut frame_fields = vec![
            ("frame.number".to_string(), (index as u64 + 1).to_string()),
            ("frame.len".to_string(), rec.origlen.to_string()),
            ("frame.cap_len".to_string(), rec.caplen.to_string()),
            (
                "frame.time_relative".to_string(),
                format!("{:.6}", rec.ts_rel_us as f64 / 1_000_000.0),
            ),
        ];
        if rec.stream_id != NO_STREAM {
            if let Some(s) = self
                .streams
                .get(rec.stream_id as usize)
                .filter(|s| s.id == rec.stream_id)
                .or_else(|| self.streams.iter().find(|s| s.id == rec.stream_id))
            {
                let key = match s.proto {
                    TransportProto::Tcp => "tcp.stream",
                    TransportProto::Udp => "udp.stream",
                    _ => "stream.id",
                };
                frame_fields.push((key.to_string(), s.proto_stream_ord.to_string()));
            } else {
                frame_fields.push(("stream.id".to_string(), rec.stream_id.to_string()));
            }
            frame_fields.push((
                "futilewire.stream_id".to_string(),
                rec.stream_id.to_string(),
            ));
        }
        layers.push(PacketLayer {
            name: "Frame".to_string(),
            fields: frame_fields,
        });
        layers.extend(parsed.layers.iter().cloned());
        layers.extend(reassembled_layers);

        let summary = {
            let s = self.packet_summary(index);
            if s.is_empty() { parsed.summary } else { s }
        };

        Ok(PacketDetail {
            frame_number: index as u32 + 1,
            timestamp_us: self.base_ts_us.saturating_add(rec.ts_rel_us),
            caplen: rec.caplen,
            origlen: rec.origlen,
            stream_id: if rec.stream_id == NO_STREAM {
                None
            } else {
                Some(rec.stream_id)
            },
            proto_label: self.packet_protocol_label(index).to_string(),
            summary,
            layers,
            raw,
        })
    }

    /// Re-read only packets belonging to a stream and reassemble their payload.
    pub fn follow_stream(
        &self,
        stream_id: u32,
        max_bytes: usize,
    ) -> Result<StreamPayload, CoreError> {
        let summary = self
            .streams
            .get(stream_id as usize)
            .ok_or(CoreError::OutOfBounds(stream_id as usize))?;

        let mut file = std::fs::File::open(&self.path)?;

        match summary.proto {
            TransportProto::Tcp => {
                let mut assembler = TcpStreamAssembler::new(max_bytes);
                for &idx_u32 in self.packets_for_stream(stream_id) {
                    let idx = idx_u32 as usize;
                    let Some(rec) = self.packets.get(idx) else {
                        continue;
                    };
                    let bytes = self.read_packet_bytes_from(&mut file, idx)?;
                    let bytes_for_parse = self.normalize_btsnoop_bytes(idx, rec, &bytes);
                    let mut parsed =
                        protocols::parse_packet(bytes_for_parse.as_ref(), rec.link_type);
                    if let Some((proto_num, full)) = self.reassembled_frags.get(&(idx as u32)) {
                        protocols::reparse_reassembled(&mut parsed, *proto_num, full);
                    }
                    if parsed.transport != Some(TransportProto::Tcp) {
                        continue;
                    }
                    if parsed.tcp_seq.is_none() {
                        continue;
                    }
                    let payload: &[u8] =
                        if let Some((_, full)) = self.reassembled_frags.get(&(idx as u32)) {
                            let start = parsed.l4_payload_offset.min(full.len());
                            let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
                            &full[start..end]
                        } else {
                            parsed.l4_payload(&bytes)
                        };
                    let is_b2a = packet_is_b2a(summary, &parsed);
                    let seq = parsed.tcp_seq.unwrap_or(0);
                    assembler.push(is_b2a, seq, payload);
                }
                let truncated = assembler.is_truncated() || summary.truncated;
                Ok(StreamPayload {
                    stream_id,
                    segments: assembler.assemble(),
                    truncated,
                })
            }
            TransportProto::Udp => {
                let mut segments = Vec::new();
                let mut used = 0usize;
                let mut truncated = summary.truncated;
                for &idx_u32 in self.packets_for_stream(stream_id) {
                    let idx = idx_u32 as usize;
                    let Some(rec) = self.packets.get(idx) else {
                        continue;
                    };
                    let bytes = self.read_packet_bytes_from(&mut file, idx)?;
                    let bytes_for_parse = self.normalize_btsnoop_bytes(idx, rec, &bytes);
                    let mut parsed =
                        protocols::parse_packet(bytes_for_parse.as_ref(), rec.link_type);
                    if let Some((proto_num, full)) = self.reassembled_frags.get(&(idx as u32)) {
                        protocols::reparse_reassembled(&mut parsed, *proto_num, full);
                    }
                    if parsed.transport != Some(TransportProto::Udp) {
                        continue;
                    }
                    let payload: &[u8] =
                        if let Some((_, full)) = self.reassembled_frags.get(&(idx as u32)) {
                            let start = parsed.l4_payload_offset.min(full.len());
                            let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
                            &full[start..end]
                        } else {
                            parsed.l4_payload(&bytes)
                        };
                    if payload.is_empty() {
                        continue;
                    }
                    let remaining = max_bytes.saturating_sub(used);
                    if remaining == 0 {
                        truncated = true;
                        continue;
                    }
                    let take = payload.len().min(remaining);
                    if take < payload.len() {
                        truncated = true;
                    }
                    let is_b2a = packet_is_b2a(summary, &parsed);
                    segments.push(StreamSegment {
                        is_b2a,
                        data: payload[..take].to_vec(),
                    });
                    used += take;
                }
                Ok(StreamPayload {
                    stream_id,
                    segments,
                    truncated,
                })
            }
            _ => {
                // Non-TCP/UDP streams carry no followable payload in this build.
                Ok(StreamPayload {
                    stream_id,
                    segments: Vec::new(),
                    truncated: summary.truncated,
                })
            }
        }
    }

    /// Re-read TCP packets for a stream in capture arrival order, preserving
    /// client/server interleaving while deduplicating retransmitted/overlapping
    /// bytes per direction and enforcing `max_bytes`.
    ///
    /// Unlike [`Self::follow_stream`], which groups all A→B chunks before B→A
    /// chunks, this preserves request/response turn ordering needed for
    /// lockstep protocols such as SMTP `DATA`/`354`.
    pub fn follow_tcp_stream_chronological(
        &self,
        stream_id: u32,
        max_bytes: usize,
    ) -> Result<StreamPayload, CoreError> {
        let summary = self
            .streams
            .get(stream_id as usize)
            .ok_or(CoreError::OutOfBounds(stream_id as usize))?;
        if summary.proto != TransportProto::Tcp {
            return self.follow_stream(stream_id, max_bytes);
        }

        let mut file = std::fs::File::open(&self.path)?;
        let mut segments: Vec<StreamSegment> = Vec::new();
        let mut first_seq: [Option<u32>; 2] = [None, None];
        let mut next_seq: [Option<u32>; 2] = [None, None];
        let mut used = 0usize;
        let mut truncated = summary.truncated;

        for &idx_u32 in self.packets_for_stream(stream_id) {
            let idx = idx_u32 as usize;
            let Some(rec) = self.packets.get(idx) else {
                continue;
            };
            let bytes = self.read_packet_bytes_from(&mut file, idx)?;
            let bytes_for_parse = self.normalize_btsnoop_bytes(idx, rec, &bytes);
            let mut parsed = protocols::parse_packet(bytes_for_parse.as_ref(), rec.link_type);
            if let Some((proto_num, full)) = self.reassembled_frags.get(&(idx as u32)) {
                protocols::reparse_reassembled(&mut parsed, *proto_num, full);
            }
            if parsed.transport != Some(TransportProto::Tcp) {
                continue;
            }
            let Some(seq) = parsed.tcp_seq else {
                continue;
            };
            let payload: &[u8] = if let Some((_, full)) = self.reassembled_frags.get(&(idx as u32))
            {
                let start = parsed.l4_payload_offset.min(full.len());
                let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
                &full[start..end]
            } else {
                parsed.l4_payload(&bytes)
            };
            if payload.is_empty() {
                continue;
            }

            let is_b2a = packet_is_b2a(summary, &parsed);
            let dir_idx = usize::from(is_b2a);
            let tail: &[u8] = if let Some(expected) = next_seq[dir_idx] {
                let diff = seq.wrapping_sub(expected) as i32;
                if diff > 0 {
                    truncated = true;
                    payload
                } else if diff < 0 {
                    if let Some(first) = first_seq[dir_idx]
                        && (seq.wrapping_sub(first) as i32) < 0
                    {
                        truncated = true;
                    }
                    let skip = expected.wrapping_sub(seq) as usize;
                    if skip >= payload.len() {
                        continue;
                    }
                    &payload[skip..]
                } else {
                    payload
                }
            } else {
                first_seq[dir_idx] = Some(seq);
                payload
            };
            if tail.is_empty() {
                continue;
            }
            let remaining = max_bytes.saturating_sub(used);
            if remaining == 0 {
                truncated = true;
                break;
            }
            let take = tail.len().min(remaining);
            if take < tail.len() {
                truncated = true;
            }
            let chunk = &tail[..take];
            let chunk_start_seq = if tail.len() == payload.len() {
                seq
            } else {
                seq.wrapping_add((payload.len() - tail.len()) as u32)
            };
            next_seq[dir_idx] = Some(chunk_start_seq.wrapping_add(take as u32));
            if let Some(last) = segments.last_mut()
                && last.is_b2a == is_b2a
            {
                last.data.extend_from_slice(chunk);
            } else {
                segments.push(StreamSegment {
                    is_b2a,
                    data: chunk.to_vec(),
                });
            }
            used += take;
        }

        Ok(StreamPayload {
            stream_id,
            segments,
            truncated,
        })
    }

    /// Packet indices belonging to `stream_id` (empty when out of range).
    pub fn packets_for_stream(&self, stream_id: u32) -> &[u32] {
        self.stream_packets
            .get(stream_id as usize)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Whether the packet at `index` carried a timestamp (false for PCAPNG SPB).
    pub fn packet_has_timestamp(&self, index: usize) -> bool {
        let byte_idx = index >> 3;
        let bit = index & 7;
        match self.ts_missing.get(byte_idx) {
            Some(b) => (b & (1 << bit)) == 0,
            None => true,
        }
    }

    /// Resolve `(source, destination)` IP addresses with stream and non-stream fallbacks.
    pub fn packet_endpoints_with_fallback(&self, index: usize) -> Option<(IpAddr, IpAddr)> {
        let rec = self.packets.get(index)?;
        if rec.stream_id != NO_STREAM {
            let s = self
                .streams
                .get(rec.stream_id as usize)
                .filter(|s| s.id == rec.stream_id)
                .or_else(|| self.streams.iter().find(|s| s.id == rec.stream_id))?;
            if self.packet_is_b2a_fast(index) {
                Some((s.dst_ip, s.src_ip))
            } else {
                Some((s.src_ip, s.dst_ip))
            }
        } else {
            self.non_stream_endpoints.get(&(index as u32)).copied()
        }
    }

    /// Return the per-protocol stream ordinal (`tcp.stream` / `udp.stream`) for a global `stream_id`.
    pub fn proto_stream_ord_for(&self, stream_id: u32) -> Option<u32> {
        self.streams
            .get(stream_id as usize)
            .filter(|s| s.id == stream_id)
            .or_else(|| self.streams.iter().find(|s| s.id == stream_id))
            .map(|s| s.proto_stream_ord)
    }

    /// Resolve a global `stream_id` from a transport protocol and per-protocol ordinal.
    pub fn stream_id_for_proto_ord(&self, proto: TransportProto, ord: u32) -> Option<u32> {
        self.streams
            .iter()
            .find(|s| s.proto == proto && s.proto_stream_ord == ord)
            .map(|s| s.id)
    }

    /// Format an `(ip, port)` endpoint using bracketed `[ipv6]:port` notation for IPv6.
    pub fn format_endpoint(ip: IpAddr, port: u16) -> String {
        if port == 0 {
            ip.to_string()
        } else if ip.is_ipv6() {
            format!("[{ip}]:{port}")
        } else {
            format!("{ip}:{port}")
        }
    }

    /// Short static protocol label for a packet index.
    pub fn packet_protocol_label(&self, index: usize) -> &'static str {
        let Some(rec) = self.packets.get(index) else {
            return "Unknown";
        };
        let f = rec.proto_flags;
        if f & proto::HTTP != 0 {
            "HTTP"
        } else if f & proto::TLS != 0 {
            "TLS"
        } else if f & proto::DNS != 0 {
            "DNS"
        } else if f & proto::FTP != 0 {
            "FTP"
        } else if f & proto::SMTP != 0 {
            "SMTP"
        } else if f & proto::ARP != 0 {
            "ARP"
        } else if f & proto::ICMP != 0 {
            "ICMP"
        } else if f & proto::TCP != 0 {
            "TCP"
        } else if f & proto::UDP != 0 {
            "UDP"
        } else if f & proto::IPV6 != 0 {
            "IPv6"
        } else if f & proto::IPV4 != 0 {
            "IPv4"
        } else if f & proto::BLUETOOTH != 0 {
            "Bluetooth"
        } else if f & proto::WIRELESS_80211 != 0 {
            "802.11"
        } else if f & proto::MALFORMED != 0 {
            "Malformed"
        } else if f & proto::TRUNCATED != 0 {
            "Truncated"
        } else if matches!(rec.link_type, 189 | 220 | 249) {
            "USB"
        } else {
            "Unknown"
        }
    }

    /// Human-readable one-line summary for a packet.
    pub fn packet_summary(&self, index: usize) -> String {
        if let Some(meta) = self.meta.get(&(index as u32))
            && !meta.summary.is_empty()
        {
            return meta.summary.clone();
        }
        let Some(rec) = self.packets.get(index) else {
            return String::new();
        };
        let label = self.packet_protocol_label(index);
        if rec.stream_id != NO_STREAM {
            let ord = self
                .proto_stream_ord_for(rec.stream_id)
                .unwrap_or(rec.stream_id);
            format!("{label} · stream {ord} · {} bytes", rec.origlen)
        } else {
            format!("{label} · {} bytes", rec.origlen)
        }
    }

    /// Fast zero-I/O TCP flags lookup (returns `Some(flags)` for TCP packets when indexed).
    pub fn packet_tcp_flags_fast(&self, index: usize) -> Option<u8> {
        let rec = self.packets.get(index)?;
        if rec.proto_flags & proto::TCP == 0 {
            return None;
        }
        self.tcp_flags_per_pkt.get(index).copied()
    }

    /// Return whether a packet traveled from stream endpoint B to A (O(1) bitset lookup).
    pub fn packet_is_b2a_fast(&self, index: usize) -> bool {
        let byte_idx = index >> 3;
        let bit = index & 7;
        self.dir_b2a
            .get(byte_idx)
            .is_some_and(|b| (b & (1 << bit)) != 0)
    }

    /// Fast, zero-I/O `(source, destination)` lookup from the stream table and packed direction bitset.
    pub fn packet_endpoints_fast(&self, index: usize) -> (String, String) {
        let Some(rec) = self.packets.get(index) else {
            return (String::new(), String::new());
        };
        if rec.stream_id == NO_STREAM {
            if rec.proto_flags & proto::ARP != 0 {
                return ("ARP".to_string(), "Broadcast".to_string());
            }
            if matches!(rec.link_type, 189 | 220 | 249) {
                return ("USB".to_string(), "Host/Dev".to_string());
            }
            return ("—".to_string(), "—".to_string());
        }
        let Some(s) = self
            .streams
            .get(rec.stream_id as usize)
            .filter(|s| s.id == rec.stream_id)
            .or_else(|| self.streams.iter().find(|s| s.id == rec.stream_id))
        else {
            return ("—".to_string(), "—".to_string());
        };
        let is_b2a = self.packet_is_b2a_fast(index);
        let a = Self::format_endpoint(s.src_ip, s.src_port);
        let b = Self::format_endpoint(s.dst_ip, s.dst_port);
        if is_b2a { (b, a) } else { (a, b) }
    }

    pub(crate) fn normalize_btsnoop_bytes<'a>(
        &self,
        index: usize,
        rec: &PacketRecord,
        raw: &'a [u8],
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.format != CaptureFormat::Btsnoop {
            return std::borrow::Cow::Borrowed(raw);
        }
        if matches!(self.btsnoop_datalink, 1001 | 1002 | 2001)
            && let Some(&flags) = self.btsnoop_flags.get(index)
        {
            return protocols::normalize_btsnoop_record(self.btsnoop_datalink, flags, raw);
        }
        // Fallback for manually constructed btsnoop indices without cached metadata.
        use std::io::{Read as _, Seek as _, SeekFrom};
        if rec.file_offset < 24 {
            return std::borrow::Cow::Borrowed(raw);
        }
        let Ok(mut f) = std::fs::File::open(&self.path) else {
            return std::borrow::Cow::Borrowed(raw);
        };
        let mut header = [0u8; 16];
        if f.read_exact(&mut header).is_err() || &header[..8] != b"btsnoop\0" {
            return std::borrow::Cow::Borrowed(raw);
        }
        let datalink = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
        if !matches!(datalink, 1001 | 2001) {
            return std::borrow::Cow::Borrowed(raw);
        }
        if f.seek(SeekFrom::Start(rec.file_offset - 24)).is_err() {
            return std::borrow::Cow::Borrowed(raw);
        }
        let mut rh = [0u8; 24];
        if f.read_exact(&mut rh).is_err() {
            return std::borrow::Cow::Borrowed(raw);
        }
        let flags = u32::from_be_bytes([rh[8], rh[9], rh[10], rh[11]]);
        protocols::normalize_btsnoop_record(datalink, flags, raw)
    }

    /// Extract `(source, destination)` endpoint addresses for a packet.
    pub fn packet_endpoints(&self, index: usize) -> (String, String) {
        let Some(rec) = self.packets.get(index) else {
            return (String::new(), String::new());
        };
        let Ok(raw) = self.read_packet_bytes(index) else {
            return (String::new(), String::new());
        };
        let normalized = self.normalize_btsnoop_bytes(index, rec, &raw);
        let parsed = protocols::parse_packet(normalized.as_ref(), rec.link_type);
        match (parsed.src_ip, parsed.dst_ip) {
            (Some(src), Some(dst)) => (src.to_string(), dst.to_string()),
            _ => (String::new(), String::new()),
        }
    }
}

/// Strip/escape C0 and C1 control characters for safe terminal or GUI text display.
/// Preserves `\n` and `\t` when `allow_multiline` is true.
pub fn sanitize_terminal_text(s: &str, allow_multiline: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if (allow_multiline && (ch == '\n' || ch == '\t'))
            || (code >= 0x20 && code != 0x7f && !(0x80..=0x9f).contains(&code))
        {
            out.push(ch);
        } else if ch == '\r' && allow_multiline {
            continue;
        } else {
            out.push_str(&format!("\\x{code:02x}"));
        }
    }
    out
}

/// Sanitize untrusted packet text for single-line CLI or GUI display.
pub fn sanitize_terminal_inline(s: &str) -> String {
    sanitize_terminal_text(s, false)
}

fn packet_is_b2a(summary: &StreamSummary, parsed: &protocols::ParsedPacket) -> bool {
    match (parsed.src_ip, parsed.src_port) {
        (Some(src_ip), Some(src_port)) => {
            !(src_ip == summary.src_ip && src_port == summary.src_port)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_record_is_exactly_32_bytes() {
        assert_eq!(std::mem::size_of::<PacketRecord>(), 32);
    }

    #[test]
    fn default_reassembly_config_matches_spec() {
        let cfg = ReassemblyConfig::default();
        assert_eq!(cfg.max_stream_bytes, 32 * 1024 * 1024);
        assert_eq!(cfg.max_global_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.max_packet_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.max_frag_count, 16);
        assert_eq!(cfg.max_frag_bytes, 1024 * 1024);
        assert_eq!(cfg.frag_timeout_us, 30_000_000);
    }

    #[test]
    fn follow_tcp_stream_chronological_marks_truncated_on_gap_or_late_ooo() {
        use std::sync::atomic::{AtomicU64, Ordering};

        fn build_pcap(pkts: &[(u32, &[u8])]) -> Vec<u8> {
            let mut buf = Vec::new();
            // PCAP global header (little-endian, LINKTYPE_RAW_IP = 101).
            buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
            buf.extend_from_slice(&2u16.to_le_bytes());
            buf.extend_from_slice(&4u16.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&65535u32.to_le_bytes());
            buf.extend_from_slice(&(linktype::RAW_IP as u32).to_le_bytes());

            for (i, (seq, payload)) in pkts.iter().enumerate() {
                let ip_len = (20 + 20 + payload.len()) as u16;
                let mut pkt = Vec::with_capacity(ip_len as usize);
                // IPv4 header
                pkt.push(0x45);
                pkt.push(0);
                pkt.extend_from_slice(&ip_len.to_be_bytes());
                pkt.extend_from_slice(&(i as u16).to_be_bytes());
                pkt.extend_from_slice(&0u16.to_be_bytes());
                pkt.push(64);
                pkt.push(6); // TCP
                pkt.extend_from_slice(&0u16.to_be_bytes());
                pkt.extend_from_slice(&[10, 0, 0, 1]);
                pkt.extend_from_slice(&[10, 0, 0, 2]);
                // TCP header
                pkt.extend_from_slice(&40000u16.to_be_bytes());
                pkt.extend_from_slice(&25u16.to_be_bytes());
                pkt.extend_from_slice(&seq.to_be_bytes());
                pkt.extend_from_slice(&1u32.to_be_bytes());
                pkt.push(0x50); // data offset 5 (20 bytes)
                pkt.push(0x18); // PSH+ACK
                pkt.extend_from_slice(&8192u16.to_be_bytes());
                pkt.extend_from_slice(&0u16.to_be_bytes());
                pkt.extend_from_slice(&0u16.to_be_bytes());
                pkt.extend_from_slice(payload);

                // PCAP packet header
                buf.extend_from_slice(&(i as u32).to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
                buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
                buf.extend_from_slice(&pkt);
            }
            buf
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let run_case = |label: &str, pkts: &[(u32, &[u8])]| {
            let p = std::env::temp_dir().join(format!(
                "fw_model_gap_{}_{}_{}.pcap",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed),
                label
            ));
            std::fs::write(&p, build_pcap(pkts)).unwrap();
            let idx = crate::index_capture(&p, &ReassemblyConfig::default(), |_| {}).unwrap();
            let res = idx.follow_tcp_stream_chronological(0, 64 * 1024).unwrap();
            let _ = std::fs::remove_file(&p);
            res
        };

        // Forward sequence gap (missing bytes 6..10).
        let gap = run_case("gap", &[(1, b"HELLO"), (10, b"WORLD")]);
        assert!(gap.truncated, "forward TCP gap must set truncated");

        // Late out-of-order segment arriving after a later segment.
        let ooo = run_case("ooo", &[(10, b"WORLD"), (1, b"HELLO")]);
        assert!(ooo.truncated, "dropped late OOO segment must set truncated");

        // Exact duplicate retransmission must NOT mark truncated.
        let dup = run_case("dup", &[(1, b"HELLO"), (1, b"HELLO"), (6, b"WORLD")]);
        assert!(
            !dup.truncated,
            "duplicate retransmit must not set truncated"
        );
    }
}
