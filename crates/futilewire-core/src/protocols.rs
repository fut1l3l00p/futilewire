//! Link/network/transport/application protocol parsing for the pure-Rust engine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{PacketLayer, TransportProto, linktype, proto};

/// IPv4 fragment metadata embedded in a [`ParsedPacket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4FragmentInfo {
    pub id: u16,
    pub offset: usize,
    pub more_fragments: bool,
    pub protocol: u8,
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Decoded SocketCAN / CAN-FD frame metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanFrameInfo {
    pub can_id: u32,
    pub is_extended: bool,
    pub is_rtr: bool,
    pub is_err: bool,
    pub is_fd: bool,
    pub fd_brs: bool,
    pub fd_esi: bool,
    pub dlc: u8,
    pub data: Vec<u8>,
}

/// Parse a libpcap `LINKTYPE_CAN_SOCKETCAN` (227) frame per the SocketCAN ABI.
pub fn parse_socketcan_frame(bytes: &[u8]) -> Option<CanFrameInfo> {
    if bytes.len() < 8 {
        return None;
    }
    let raw_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let is_extended = (raw_id & 0x8000_0000) != 0;
    let is_rtr = (raw_id & 0x4000_0000) != 0;
    let is_err = (raw_id & 0x2000_0000) != 0;
    let can_id = if is_extended {
        raw_id & 0x1FFF_FFFF
    } else {
        raw_id & 0x07FF
    };
    let dlc = bytes[4];
    let fd_flags = bytes[5];
    let is_fd = (fd_flags & 0x04) != 0 || dlc > 8 || bytes.len() > 16;
    let fd_brs = is_fd && (fd_flags & 0x01) != 0;
    let fd_esi = is_fd && (fd_flags & 0x02) != 0;
    let max_len = if is_fd { 64usize } else { 8usize };
    let available = bytes.len().saturating_sub(8);
    let data_len = (dlc as usize).min(max_len).min(available);
    let data = bytes[8..8 + data_len].to_vec();
    Some(CanFrameInfo {
        can_id,
        is_extended,
        is_rtr,
        is_err,
        is_fd,
        fd_brs,
        fd_esi,
        dlc,
        data,
    })
}

/// Unified parsed view shared by the indexer, detail view, and filter engine.
#[derive(Clone, Debug, Default)]
pub struct ParsedPacket {
    pub proto_flags: u16,
    pub can: Option<CanFrameInfo>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub transport: Option<TransportProto>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub tcp_flags: u8,
    /// Offset of the L4 payload relative to the packet bytes passed to `parse_packet`.
    pub l4_payload_offset: usize,
    pub l4_payload_len: usize,
    pub ipv4_fragment: Option<Ipv4FragmentInfo>,
    pub http_method: Option<String>,
    pub http_uri: Option<String>,
    pub http_host: Option<String>,
    pub http_status: Option<u16>,
    pub dns_qname: Option<String>,
    pub tls_sni: Option<String>,
    pub tls_alpn: Option<String>,
    pub tls_ja3: Option<String>,
    pub tls_ja3_raw: Option<String>,
    pub tls_ja3s: Option<String>,
    pub tls_ja3s_raw: Option<String>,
    pub ftp_line: Option<String>,
    pub smtp_line: Option<String>,
    pub summary: String,
    pub layers: Vec<PacketLayer>,
    /// Internal lightweight-mode marker used by the indexing hot path.
    pub(crate) meta_only: bool,
    /// Whether this packet carried a non-handshake TLS application-data record.
    pub(crate) tls_application_data: bool,
}

impl ParsedPacket {
    /// Borrow the L4 payload slice from the original captured packet bytes.
    pub fn l4_payload<'a>(&self, packet_bytes: &'a [u8]) -> &'a [u8] {
        let start = self.l4_payload_offset;
        let Some(end) = start.checked_add(self.l4_payload_len) else {
            return &[];
        };
        if end > packet_bytes.len() {
            return &[];
        }
        &packet_bytes[start..end]
    }
}

fn be16(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn be32(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn push_hex_byte(out: &mut String, b: u8) {
    out.push(HEX_LOWER[(b >> 4) as usize] as char);
    out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
}

fn mac_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        push_hex_byte(&mut s, *b);
    }
    s
}

fn push_layer(out: &mut ParsedPacket, name: &str, fields: Vec<(String, String)>) {
    if out.meta_only {
        return;
    }
    out.layers.push(PacketLayer {
        name: name.to_string(),
        fields,
    });
}

fn field(pairs: &mut Vec<(String, String)>, key: &str, value: impl ToString) {
    pairs.push((key.to_string(), value.to_string()));
}

/// Normalize one raw `btsnoop` record into the wire layout expected by [`parse_packet`].
/// - `1001` (H1 unencapsulated HCI): prepends the 1-byte H4 packet indicator derived from `flags`.
/// - `2001` (BlueZ Monitor): prepends the 4-byte `(adapter_id, opcode)` big-endian header from `flags`.
/// - `1002` (H4 HCI UART) or others: borrowed unchanged.
pub fn normalize_btsnoop_record<'a>(
    datalink: u32,
    flags: u32,
    raw: &'a [u8],
) -> std::borrow::Cow<'a, [u8]> {
    match datalink {
        1001 => {
            let is_rx = flags & 0x01 != 0;
            let cmd_or_event = flags & 0x02 != 0;
            let ptype = if cmd_or_event {
                if is_rx { 0x04u8 } else { 0x01u8 }
            } else {
                0x02u8
            };
            let mut out = Vec::with_capacity(1 + raw.len());
            out.push(ptype);
            out.extend_from_slice(raw);
            std::borrow::Cow::Owned(out)
        }
        2001 => {
            let adapter_id = ((flags >> 16) & 0xffff) as u16;
            let opcode = (flags & 0xffff) as u16;
            let mut out = Vec::with_capacity(4 + raw.len());
            out.extend_from_slice(&adapter_id.to_be_bytes());
            out.extend_from_slice(&opcode.to_be_bytes());
            out.extend_from_slice(raw);
            std::borrow::Cow::Owned(out)
        }
        _ => std::borrow::Cow::Borrowed(raw),
    }
}

/// Parse one captured packet using the specified link-layer type.
pub fn parse_packet(bytes: &[u8], link_type: u16) -> ParsedPacket {
    parse_packet_inner(bytes, link_type, false)
}

/// Lightweight parse variant for the indexing hot path: extracts protocol flags,
/// endpoints, transport metadata and application hints while skipping
/// `PacketLayer` / display-field construction.
pub fn parse_packet_meta(bytes: &[u8], link_type: u16) -> ParsedPacket {
    parse_packet_inner(bytes, link_type, true)
}

fn parse_packet_inner(bytes: &[u8], link_type: u16, meta_only: bool) -> ParsedPacket {
    let mut out = ParsedPacket {
        meta_only,
        ..ParsedPacket::default()
    };
    match link_type {
        1 => parse_ethernet(&mut out, bytes),
        0 => parse_loopback(&mut out, bytes),
        linktype::RAW_IP => parse_raw_ip(&mut out, bytes),
        linktype::IPV4 => parse_ipv4(&mut out, bytes, 0),
        linktype::IPV6 => parse_ipv6(&mut out, bytes, 0),
        linktype::LINUX_SLL => parse_linux_sll(&mut out, bytes),
        linktype::LINUX_SLL2 => parse_linux_sll2(&mut out, bytes),
        linktype::CAN_SOCKETCAN => parse_can_socketcan(&mut out, bytes),
        linktype::IEEE802_11 => {
            out.proto_flags |= proto::WIRELESS_80211;
            parse_ieee80211(&mut out, bytes, false);
        }
        linktype::IEEE802_11_RADIOTAP => {
            out.proto_flags |= proto::WIRELESS_80211;
            parse_ieee80211(&mut out, bytes, true);
        }
        linktype::BLUETOOTH_HCI_H4 | linktype::BLUETOOTH_HCI_H4_WITH_PHDR => {
            out.proto_flags |= proto::BLUETOOTH;
            parse_bluetooth_hci(&mut out, bytes, link_type);
        }
        linktype::BLUETOOTH_LINUX_MONITOR => {
            out.proto_flags |= proto::BLUETOOTH;
            parse_bluetooth_monitor(&mut out, bytes);
        }
        linktype::BLUETOOTH_LE_LL => {
            out.proto_flags |= proto::BLUETOOTH;
            if !out.meta_only {
                let mut fields = Vec::new();
                field(&mut fields, "link_type", link_type);
                field(&mut fields, "length", bytes.len());
                push_layer(&mut out, "Bluetooth BLE LL", fields);
            }
            out.summary = format!("Bluetooth BLE LL ({} bytes)", bytes.len());
        }
        189 | 220 | 249 => {
            if !out.meta_only {
                let mut fields = Vec::new();
                field(&mut fields, "link_type", link_type);
                field(&mut fields, "length", bytes.len());
                push_layer(&mut out, "USB", fields);
            }
            out.summary = format!("USB capture ({} bytes, linktype {link_type})", bytes.len());
        }
        _ => {
            out.proto_flags |= proto::MALFORMED;
            out.summary = format!("Unsupported link type {link_type}");
        }
    }
    if out.summary.is_empty() {
        out.summary = "Unknown packet".to_string();
    }
    out
}

fn parse_ethernet(out: &mut ParsedPacket, bytes: &[u8]) {
    if bytes.len() < 14 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated Ethernet header".to_string();
        return;
    }
    let collect = !out.meta_only;
    let mut fields: Vec<(String, String)> = Vec::new();
    if collect {
        let dst = mac_string(&bytes[0..6]);
        let src = mac_string(&bytes[6..12]);
        field(&mut fields, "eth.dst", &dst);
        field(&mut fields, "eth.src", &src);
    }
    let mut ethertype = be16(bytes, 12).unwrap_or(0);
    let mut offset = 14usize;
    for _ in 0..3 {
        if matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) && bytes.len() >= offset + 4 {
            let tci = be16(bytes, offset).unwrap_or(0);
            let inner = be16(bytes, offset + 2).unwrap_or(0);
            if collect {
                let mut vf = Vec::new();
                field(&mut vf, "vlan.id", tci & 0x0fff);
                field(&mut vf, "vlan.tci", format!("0x{tci:04x}"));
                push_layer(out, "802.1Q VLAN", vf);
            }
            ethertype = inner;
            offset += 4;
        } else {
            break;
        }
    }
    if collect {
        field(&mut fields, "eth.type", format!("0x{ethertype:04x}"));
        push_layer(out, "Ethernet II", fields);
    }

    if bytes.len() < offset {
        out.proto_flags |= proto::TRUNCATED;
        return;
    }
    dispatch_ethertype(out, ethertype, &bytes[offset..], offset);
}

fn dispatch_ethertype(out: &mut ParsedPacket, ethertype: u16, bytes: &[u8], base: usize) {
    match ethertype {
        0x0800 => parse_ipv4(out, bytes, base),
        0x86dd => parse_ipv6(out, bytes, base),
        0x0806 => parse_arp(out, bytes, base),
        _ => {
            out.summary = format!("EtherType 0x{ethertype:04x}");
        }
    }
}

fn parse_loopback(out: &mut ParsedPacket, bytes: &[u8]) {
    if bytes.len() < 4 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated Loopback header".to_string();
        return;
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let family = if matches!(le, 2 | 10 | 24 | 28 | 30) {
        le
    } else {
        be
    };
    let is_v6 = matches!(family, 10 | 24 | 28 | 30);
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "loopback.family", family);
        push_layer(out, "BSD Loopback", fields);
    }
    if is_v6 {
        parse_ipv6(out, &bytes[4..], 4);
    } else if family == 2 {
        parse_ipv4(out, &bytes[4..], 4);
    } else {
        out.summary = format!("Loopback family {family}");
    }
}

fn parse_linux_sll(out: &mut ParsedPacket, bytes: &[u8]) {
    if bytes.len() < 16 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated Linux SLL header".to_string();
        return;
    }
    let protocol = be16(bytes, 14).unwrap_or(0);
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "sll.pkttype", be16(bytes, 0).unwrap_or(0));
        field(&mut fields, "sll.hatype", be16(bytes, 2).unwrap_or(0));
        field(&mut fields, "sll.halen", be16(bytes, 4).unwrap_or(0));
        field(&mut fields, "sll.protocol", format!("0x{protocol:04x}"));
        push_layer(out, "Linux cooked SLL", fields);
    }
    if matches!(protocol, 0x000c | 0x000d) {
        parse_can_socketcan(out, &bytes[16..]);
        return;
    }
    dispatch_ethertype(out, protocol, &bytes[16..], 16);
}

fn parse_linux_sll2(out: &mut ParsedPacket, bytes: &[u8]) {
    if bytes.len() < 20 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated Linux SLL2 header".to_string();
        return;
    }
    let protocol = be16(bytes, 0).unwrap_or(0);
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "sll2.protocol", format!("0x{protocol:04x}"));
        field(&mut fields, "sll2.ifindex", be32(bytes, 4).unwrap_or(0));
        field(&mut fields, "sll2.hatype", be16(bytes, 8).unwrap_or(0));
        field(&mut fields, "sll2.pkttype", bytes[10]);
        field(&mut fields, "sll2.halen", bytes[11]);
        push_layer(out, "Linux cooked SLL2", fields);
    }
    if matches!(protocol, 0x000c | 0x000d) {
        parse_can_socketcan(out, &bytes[20..]);
        return;
    }
    dispatch_ethertype(out, protocol, &bytes[20..], 20);
}

fn can_data_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().saturating_mul(3));
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        push_hex_byte(&mut s, *b);
    }
    s
}

fn parse_can_socketcan(out: &mut ParsedPacket, bytes: &[u8]) {
    let Some(info) = parse_socketcan_frame(bytes) else {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated SocketCAN frame".to_string();
        return;
    };
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "can.id", format!("0x{:X}", info.can_id));
        field(&mut fields, "can.extended", info.is_extended);
        field(&mut fields, "can.rtr", info.is_rtr);
        field(&mut fields, "can.err", info.is_err);
        field(&mut fields, "can.fd", info.is_fd);
        if info.is_fd {
            field(&mut fields, "can.fd_brs", info.fd_brs);
            field(&mut fields, "can.fd_esi", info.fd_esi);
        }
        field(&mut fields, "can.len", info.dlc);
        field(&mut fields, "can.data", can_data_hex(&info.data));
        let layer_name = if info.is_fd { "CAN-FD" } else { "SocketCAN" };
        push_layer(out, layer_name, fields);
    }

    let mut summary = if info.is_fd {
        format!("CAN-FD 0x{:X}", info.can_id)
    } else {
        format!("CAN 0x{:X}", info.can_id)
    };
    if info.is_extended {
        summary.push_str(" (EXT)");
    }
    if info.is_rtr {
        summary.push_str(" (RTR)");
    }
    if info.is_err {
        summary.push_str(" (ERR)");
    }
    summary.push_str(&format!(" [{}]", info.data.len()));
    for b in &info.data {
        summary.push(' ');
        push_hex_byte(&mut summary, *b);
    }
    out.summary = summary;
    out.can = Some(info);
}

fn parse_raw_ip(out: &mut ParsedPacket, bytes: &[u8]) {
    parse_raw_ip_at(out, bytes, 0);
}

fn parse_raw_ip_at(out: &mut ParsedPacket, bytes: &[u8], base: usize) {
    match bytes.first().map(|b| b >> 4) {
        Some(4) => parse_ipv4(out, bytes, base),
        Some(6) => parse_ipv6(out, bytes, base),
        _ => {
            out.proto_flags |= proto::MALFORMED;
            out.summary = "Invalid raw IP version".to_string();
        }
    }
}

fn parse_bluetooth_monitor(out: &mut ParsedPacket, bytes: &[u8]) {
    let mut fields: Vec<(String, String)> = Vec::new();
    if !out.meta_only {
        field(&mut fields, "link_type", linktype::BLUETOOTH_LINUX_MONITOR);
        field(&mut fields, "length", bytes.len());
    }
    if bytes.len() < 4 {
        out.proto_flags |= proto::TRUNCATED;
        push_layer(out, "Bluetooth Linux Monitor", fields);
        out.summary = "Truncated Bluetooth Linux Monitor header".to_string();
        return;
    }
    let adapter_id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
    if !out.meta_only {
        field(&mut fields, "btmon.adapter_id", adapter_id);
        field(&mut fields, "btmon.opcode", format!("0x{opcode:04x}"));
    }
    push_layer(out, "Bluetooth Linux Monitor", fields);
    let body = &bytes[4..];
    match opcode {
        0x0002 => out.summary = format!("btmon HCI Command ({} bytes)", body.len()),
        0x0003 => out.summary = format!("btmon HCI Event ({} bytes)", body.len()),
        0x0004 | 0x0005 => {
            let mut wrapped = Vec::with_capacity(1 + body.len());
            wrapped.push(0x02);
            wrapped.extend_from_slice(body);
            parse_bluetooth_acl(out, &wrapped);
        }
        0x0006 | 0x0007 => out.summary = format!("btmon HCI SCO ({} bytes)", body.len()),
        _ => out.summary = format!("btmon opcode 0x{opcode:04x} ({} bytes)", body.len()),
    }
}

fn parse_bluetooth_hci(out: &mut ParsedPacket, bytes: &[u8], link_type: u16) {
    let mut fields: Vec<(String, String)> = Vec::new();
    if !out.meta_only {
        field(&mut fields, "link_type", link_type);
        field(&mut fields, "length", bytes.len());
    }
    let payload = if link_type == linktype::BLUETOOTH_HCI_H4_WITH_PHDR {
        if bytes.len() < 4 {
            out.proto_flags |= proto::TRUNCATED;
            push_layer(out, "Bluetooth HCI", fields);
            out.summary = "Truncated Bluetooth HCI pseudo-header".to_string();
            return;
        }
        let dir = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if !out.meta_only {
            field(&mut fields, "hci.direction", format!("0x{dir:08x}"));
        }
        &bytes[4..]
    } else {
        bytes
    };
    let Some(&ptype) = payload.first() else {
        push_layer(out, "Bluetooth HCI", fields);
        out.summary = "Bluetooth HCI (0 bytes)".to_string();
        return;
    };
    if !out.meta_only {
        let ptype_name = match ptype {
            0x01 => "Command",
            0x02 => "ACL",
            0x03 => "SCO",
            0x04 => "Event",
            _ => "Unknown",
        };
        field(&mut fields, "hci.packet_type", format!("0x{ptype:02x}"));
        field(&mut fields, "hci.packet_type.name", ptype_name);
    }
    push_layer(out, "Bluetooth HCI", fields);
    match ptype {
        0x01 => {
            if payload.len() >= 4 {
                let opcode = u16::from_le_bytes([payload[1], payload[2]]);
                let plen = payload[3] as usize;
                if 4usize.saturating_add(plen) > payload.len() {
                    out.proto_flags |= proto::TRUNCATED;
                }
                out.summary = format!("HCI Command opcode 0x{opcode:04x}");
            } else {
                out.proto_flags |= proto::TRUNCATED;
                out.summary = "HCI Command (truncated)".to_string();
            }
        }
        0x02 => parse_bluetooth_acl(out, payload),
        0x03 => {
            out.summary = format!("HCI SCO ({} bytes)", payload.len());
        }
        0x04 => parse_bluetooth_event(out, payload),
        _ => {
            out.summary = format!(
                "Bluetooth HCI packet type 0x{ptype:02x} ({} bytes)",
                payload.len()
            );
        }
    }
}

fn parse_bluetooth_event(out: &mut ParsedPacket, payload: &[u8]) {
    if payload.len() < 3 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "HCI Event (truncated)".to_string();
        return;
    }
    let event = payload[1];
    let plen = payload[2] as usize;
    if 3usize.saturating_add(plen) > payload.len() {
        out.proto_flags |= proto::TRUNCATED;
    }
    let end = 3usize.saturating_add(plen).min(payload.len());
    let params = &payload[3..end];
    if event != 0x3e {
        out.summary = format!("HCI Event 0x{event:02x} ({} bytes)", params.len());
        return;
    }
    let Some(&sub) = params.first() else {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "HCI LE Meta Event (truncated)".to_string();
        return;
    };
    let sp = &params[1..];
    match sub {
        0x02 => {
            let mut summary = "HCI LE Advertising Report".to_string();
            if sp.len() >= 2 {
                let num = sp[0];
                let report = &sp[1..];
                if report.len() >= 9 {
                    let addr = mac_string_reversed(&report[2..8]);
                    let data_len = report[8] as usize;
                    let data_start = 9usize;
                    if data_start.saturating_add(data_len) > report.len() {
                        out.proto_flags |= proto::TRUNCATED;
                    }
                    let data_end = data_start.saturating_add(data_len).min(report.len());
                    let data = &report[data_start..data_end];
                    let name = parse_ad_name(data);
                    let rssi = report.get(data_end).map(|&b| b as i8);
                    summary.push_str(&format!(" reports={num} addr={addr}"));
                    if let Some(n) = name {
                        summary.push_str(&format!(" name=\"{n}\""));
                    }
                    if let Some(r) = rssi {
                        summary.push_str(&format!(" rssi={r}"));
                    }
                } else {
                    summary.push_str(&format!(" reports={num}"));
                }
            }
            out.summary = summary;
        }
        0x01 | 0x0a => {
            let label = if sub == 0x01 {
                "HCI LE Connection Complete"
            } else {
                "HCI LE Enhanced Connection Complete"
            };
            if sp.len() >= 11 {
                let status = sp[0];
                let handle = u16::from_le_bytes([sp[1], sp[2]]) & 0x0fff;
                let addr = mac_string_reversed(&sp[5..11]);
                out.summary = format!("{label} status={status} handle=0x{handle:04x} peer={addr}");
            } else {
                out.summary = label.to_string();
            }
        }
        0x0d => {
            let mut summary = "HCI LE Extended Advertising Report".to_string();
            if sp.len() > 24 {
                let report = &sp[1..];
                let addr = mac_string_reversed(&report[3..9]);
                let data_len = report[23] as usize;
                if 24usize.saturating_add(data_len) > report.len() {
                    out.proto_flags |= proto::TRUNCATED;
                }
                let data_end = (24 + data_len).min(report.len());
                let data = &report[24..data_end];
                let name = parse_ad_name(data);
                let rssi = report[13] as i8;
                summary.push_str(&format!(" addr={addr} rssi={rssi}"));
                if let Some(n) = name {
                    summary.push_str(&format!(" name=\"{n}\""));
                }
            }
            out.summary = summary;
        }
        other => {
            out.summary = format!("HCI LE Meta Event 0x{other:02x}");
        }
    }
}

fn parse_bluetooth_acl(out: &mut ParsedPacket, payload: &[u8]) {
    if payload.len() < 5 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "HCI ACL (truncated)".to_string();
        return;
    }
    let hdr = u16::from_le_bytes([payload[1], payload[2]]);
    let conn = hdr & 0x0fff;
    let pb = (hdr >> 12) & 0x03;
    let dlen = u16::from_le_bytes([payload[3], payload[4]]) as usize;
    if 5usize.saturating_add(dlen) > payload.len() {
        out.proto_flags |= proto::TRUNCATED;
    }
    let end = 5usize.saturating_add(dlen).min(payload.len());
    let data = &payload[5..end];
    let mut summary = format!("HCI ACL conn=0x{conn:04x} pb={pb} len={dlen}");
    if data.len() >= 4 {
        let l2len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let cid = u16::from_le_bytes([data[2], data[3]]);
        if 4usize.saturating_add(l2len) > data.len() {
            out.proto_flags |= proto::TRUNCATED;
        }
        let l2_end = 4usize.saturating_add(l2len).min(data.len());
        let l2 = &data[4..l2_end];
        summary.push_str(&format!(" L2CAP cid=0x{cid:04x} len={l2len}"));
        if cid == 0x0004 && !l2.is_empty() {
            let op = l2[0];
            summary.push_str(&format!(" ATT opcode=0x{op:02x}"));
            if matches!(op, 0x0a | 0x0c | 0x12 | 0x16 | 0x52 | 0x1b | 0x1d) && l2.len() >= 3 {
                let handle = u16::from_le_bytes([l2[1], l2[2]]);
                summary.push_str(&format!(" handle=0x{handle:04x}"));
                if matches!(op, 0x12 | 0x52 | 0x1b | 0x1d) && l2.len() > 3 {
                    summary.push_str(&format!(" value={} bytes", l2.len() - 3));
                }
            }
        } else if matches!(cid, 0x0001 | 0x0005) {
            summary.push_str(" Signaling");
        }
    }
    out.summary = summary;
}

fn mac_string_reversed(bytes: &[u8]) -> String {
    let rev: Vec<u8> = bytes.iter().rev().copied().collect();
    mac_string(&rev)
}

fn parse_ad_name(data: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos + 1 < data.len() {
        let len = data[pos] as usize;
        if len == 0 {
            break;
        }
        if pos + 1 + len > data.len() {
            break;
        }
        let ad_type = data[pos + 1];
        if ad_type == 0x08 || ad_type == 0x09 {
            let val = &data[pos + 2..pos + 1 + len];
            let name = String::from_utf8_lossy(val);
            let name = name.trim_matches('\0').to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        pos += 1 + len;
    }
    None
}

fn wifi_ie_summary(ies: &[u8]) -> (Option<String>, Option<u8>) {
    let mut ssid = None;
    let mut channel = None;
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos + 2 <= ies.len() && guard < 256 {
        guard += 1;
        let tag = ies[pos];
        let len = ies[pos + 1] as usize;
        let start = pos + 2;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > ies.len() {
            break;
        }
        let value = &ies[start..end];
        match tag {
            0 => {
                let take = value.len().min(32);
                let mut trimmed = &value[..take];
                while trimmed.last() == Some(&0) {
                    trimmed = &trimmed[..trimmed.len() - 1];
                }
                if !trimmed.is_empty() && !trimmed.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    ssid = Some(String::from_utf8_lossy(trimmed).into_owned());
                }
            }
            3 => {
                if let Some(&ch) = value.first() {
                    channel = Some(ch);
                }
            }
            _ => {}
        }
        pos = end;
    }
    (ssid, channel)
}

fn eapol_key_summary(raw: &[u8]) -> String {
    if raw.len() < 4 {
        return "EAPOL".to_string();
    }
    let eapol_type = raw[1];
    if eapol_type != 3 {
        return format!("EAPOL type={eapol_type}");
    }
    if raw.len() < 7 {
        return "EAPOL-Key".to_string();
    }
    let ki = u16::from_be_bytes([raw[5], raw[6]]);
    let ack = ki & 0x0080 != 0;
    let mic = ki & 0x0100 != 0;
    let install = ki & 0x0040 != 0;
    let secure = ki & 0x0200 != 0;
    let msg = if ack && !mic {
        "M1"
    } else if !ack && mic && !secure {
        "M2"
    } else if ack && mic && install {
        "M3"
    } else if !ack && mic && secure && !install {
        "M4"
    } else {
        "M?"
    };
    format!("EAPOL-Key {msg} key_info=0x{ki:04x}")
}

fn parse_ieee80211(out: &mut ParsedPacket, bytes: &[u8], radiotap: bool) {
    let mut meta = None;
    let mut start = 0usize;
    if radiotap {
        let Some(m) = crate::wifi::parse_radiotap_meta(bytes) else {
            out.proto_flags |= proto::TRUNCATED;
            out.summary = "Invalid Radiotap header".to_string();
            return;
        };
        meta = Some(m);
        start = m.header_len;
    }
    if start >= bytes.len() {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated 802.11 frame".to_string();
        return;
    }
    let mut frame: &[u8] = &bytes[start..];
    if meta.is_some_and(|m| m.has_fcs) {
        if frame.len() <= 4 {
            out.proto_flags |= proto::TRUNCATED;
            out.summary = "Truncated 802.11 FCS".to_string();
            return;
        }
        frame = &frame[..frame.len() - 4];
    }
    if frame.len() < 2 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated 802.11 frame".to_string();
        return;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let frame_type = (fc >> 2) & 0x3;
    let subtype = ((fc >> 4) & 0xf) as u8;
    let flags = (fc >> 8) as u8;
    let to_ds = flags & 0x01 != 0;
    let from_ds = flags & 0x02 != 0;
    let protected = flags & 0x40 != 0;

    let collect = !out.meta_only;
    let mut fields: Vec<(String, String)> = Vec::new();
    if collect {
        field(&mut fields, "wlan.fc_type", frame_type);
        field(&mut fields, "wlan.fc_subtype", subtype);
        field(&mut fields, "wlan.flags", format!("0x{flags:02x}"));
        if let Some(m) = meta {
            if let Some(rssi) = m.rssi_dbm {
                field(&mut fields, "radiotap.rssi_dbm", rssi);
            }
            if let Some(freq) = m.freq_mhz {
                field(&mut fields, "radiotap.freq_mhz", freq);
            }
            if let Some(ch) = m.channel {
                field(&mut fields, "radiotap.channel", ch);
            }
        }
    }

    if frame_type == 0 {
        if frame.len() >= 24 {
            let addr1 = mac_string(&frame[4..10]);
            let addr2 = mac_string(&frame[10..16]);
            let addr3 = mac_string(&frame[16..22]);
            if collect {
                field(&mut fields, "wlan.da", &addr1);
                field(&mut fields, "wlan.sa", &addr2);
                field(&mut fields, "wlan.bssid", &addr3);
            }
            push_layer(out, "IEEE 802.11", fields);
            let body = &frame[24..];
            let display_ssid =
                |ssid: Option<String>| -> String { ssid.unwrap_or_else(|| "<hidden>".to_string()) };
            match subtype {
                8 | 5 => {
                    if body.len() >= 12 {
                        let (ssid, ch) = wifi_ie_summary(&body[12..]);
                        let label = if subtype == 8 {
                            "Beacon"
                        } else {
                            "Probe Response"
                        };
                        out.summary = format!(
                            "802.11 {label} SSID=\"{}\" BSSID={addr3} channel={}",
                            display_ssid(ssid),
                            ch.map_or_else(|| "?".to_string(), |c| c.to_string())
                        );
                    } else {
                        out.summary = format!("802.11 management subtype={subtype}");
                    }
                }
                4 => {
                    let (ssid, ch) = wifi_ie_summary(body);
                    out.summary = format!(
                        "802.11 Probe Request SSID=\"{}\" STA={addr2} channel={}",
                        display_ssid(ssid),
                        ch.map_or_else(|| "?".to_string(), |c| c.to_string())
                    );
                }
                0 | 2 => {
                    let fixed = if subtype == 0 { 4usize } else { 10usize };
                    let ies = body.get(fixed..).unwrap_or(&[]);
                    let (ssid, _) = wifi_ie_summary(ies);
                    let label = if subtype == 0 {
                        "Association Request"
                    } else {
                        "Reassociation Request"
                    };
                    out.summary = format!(
                        "802.11 {label} SSID=\"{}\" STA={addr2} BSSID={addr3}",
                        display_ssid(ssid)
                    );
                }
                10 | 12 => {
                    let reason = if body.len() >= 2 {
                        u16::from_le_bytes([body[0], body[1]])
                    } else {
                        0
                    };
                    let label = if subtype == 12 {
                        "Deauthentication"
                    } else {
                        "Disassociation"
                    };
                    out.summary = format!(
                        "802.11 {label} reason={reason} src={addr2} dst={addr1} bssid={addr3}"
                    );
                }
                _ => {
                    out.summary = format!("802.11 management subtype={subtype}");
                }
            }
            return;
        }
        push_layer(out, "IEEE 802.11", fields);
        out.proto_flags |= proto::TRUNCATED;
        out.summary = format!("802.11 frame type={frame_type} subtype={subtype}");
        return;
    }
    if frame_type == 1 {
        push_layer(out, "IEEE 802.11", fields);
        out.summary = format!("802.11 control subtype={subtype}");
        return;
    }
    if frame.len() >= 24 && collect {
        let addr1 = mac_string(&frame[4..10]);
        let addr2 = mac_string(&frame[10..16]);
        let addr3 = mac_string(&frame[16..22]);
        let (bssid, sa, da) = match (to_ds, from_ds) {
            (false, false) => (addr3, addr2, addr1),
            (true, false) => (addr1, addr2, addr3),
            (false, true) => (addr2, addr3, addr1),
            (true, true) => {
                if frame.len() >= 30 {
                    (addr1, mac_string(&frame[24..30]), addr3)
                } else {
                    (addr1, addr2, addr3)
                }
            }
        };
        field(&mut fields, "wlan.bssid", &bssid);
        field(&mut fields, "wlan.sa", &sa);
        field(&mut fields, "wlan.da", &da);
    }
    push_layer(out, "IEEE 802.11", fields);

    if frame_type != 2 {
        out.summary = format!("802.11 frame type={frame_type} subtype={subtype}");
        return;
    }
    if protected {
        out.summary = "802.11 protected data".to_string();
        return;
    }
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
    if frame.len() < header_len {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated 802.11 data header".to_string();
        return;
    }
    let l3 = &frame[header_len..];
    if l3.len() >= 8 && l3[0] == 0xaa && l3[1] == 0xaa && l3[2] == 0x03 {
        if l3[3..8] == [0x00, 0x00, 0x00, 0x88, 0x8e] {
            out.summary = format!("802.11 {}", eapol_key_summary(&l3[8..]));
            return;
        }
        let ethertype = be16(l3, 6).unwrap_or(0);
        dispatch_ethertype(out, ethertype, &l3[8..], start + header_len + 8);
    } else {
        out.summary = "802.11 data".to_string();
    }
}

fn parse_arp(out: &mut ParsedPacket, bytes: &[u8], _base: usize) {
    out.proto_flags |= proto::ARP;
    if bytes.len() < 8 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated ARP header".to_string();
        return;
    }
    let htype = be16(bytes, 0).unwrap_or(0);
    let ptype = be16(bytes, 2).unwrap_or(0);
    let hlen = bytes[4] as usize;
    let plen = bytes[5] as usize;
    let op = be16(bytes, 6).unwrap_or(0);
    let mut fields: Vec<(String, String)> = Vec::new();
    if !out.meta_only {
        field(&mut fields, "arp.hardware_type", htype);
        field(&mut fields, "arp.protocol_type", format!("0x{ptype:04x}"));
        field(&mut fields, "arp.opcode", op);
    }
    let mut summary_op = match op {
        1 => "request".to_string(),
        2 => "reply".to_string(),
        other => format!("op {other}"),
    };
    if ptype == 0x0800 && hlen == 6 && plen == 4 && bytes.len() >= 8 + 2 * (hlen + plen) {
        let spa = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]);
        let tpa = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
        if !out.meta_only {
            let sha = mac_string(&bytes[8..14]);
            let tha = mac_string(&bytes[18..24]);
            field(&mut fields, "arp.src.hw_mac", &sha);
            field(&mut fields, "arp.src.proto_ipv4", spa);
            field(&mut fields, "arp.dst.hw_mac", &tha);
            field(&mut fields, "arp.dst.proto_ipv4", tpa);
        }
        summary_op = format!("{summary_op} {spa} -> {tpa}");
    }
    push_layer(out, "ARP", fields);
    out.summary = format!("ARP {summary_op}");
}

fn parse_ipv4(out: &mut ParsedPacket, bytes: &[u8], base: usize) {
    out.proto_flags |= proto::IPV4;
    if bytes.len() < 20 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated IPv4 header".to_string();
        return;
    }
    let version = bytes[0] >> 4;
    let ihl = ((bytes[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < 20 {
        out.proto_flags |= proto::MALFORMED;
        out.summary = "Invalid IPv4 header".to_string();
        return;
    }
    if bytes.len() < ihl {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated IPv4 options".to_string();
        return;
    }
    let total_len = be16(bytes, 2).unwrap_or(0) as usize;
    if total_len < ihl {
        out.proto_flags |= proto::MALFORMED;
        out.summary = "Invalid IPv4 total length".to_string();
        return;
    }
    let id = be16(bytes, 4).unwrap_or(0);
    let flags_frag = be16(bytes, 6).unwrap_or(0);
    let ttl = bytes[8];
    let protocol = bytes[9];
    let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    out.src_ip = Some(IpAddr::V4(src));
    out.dst_ip = Some(IpAddr::V4(dst));

    let available_end = bytes.len().min(total_len);
    if total_len > bytes.len() {
        out.proto_flags |= proto::TRUNCATED;
    }

    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "ip.version", 4);
        field(&mut fields, "ip.hdr_len", ihl);
        field(&mut fields, "ip.len", total_len);
        field(&mut fields, "ip.id", format!("0x{id:04x}"));
        field(&mut fields, "ip.flags", format!("0x{:x}", flags_frag >> 13));
        field(
            &mut fields,
            "ip.frag_offset",
            (flags_frag & 0x1fff) as usize * 8,
        );
        field(&mut fields, "ip.ttl", ttl);
        field(&mut fields, "ip.proto", protocol);
        field(&mut fields, "ip.src", src);
        field(&mut fields, "ip.dst", dst);
        push_layer(out, "IPv4", fields);
    }

    let more_fragments = flags_frag & 0x2000 != 0;
    let frag_offset = (flags_frag & 0x1fff) as usize * 8;
    if more_fragments || frag_offset != 0 {
        out.proto_flags |= proto::FRAGMENTED;
        out.ipv4_fragment = Some(Ipv4FragmentInfo {
            id,
            offset: frag_offset,
            more_fragments,
            protocol,
            payload_offset: base + ihl,
            payload_len: available_end.saturating_sub(ihl),
        });
        out.summary =
            format!("IPv4 fragment id=0x{id:04x} offset={frag_offset} mf={more_fragments}");
        return;
    }

    if available_end <= ihl {
        out.summary = format!("IPv4 {src} -> {dst} proto={protocol}");
        return;
    }
    parse_transport(out, protocol, &bytes[ihl..available_end], base + ihl, 4);
}

fn parse_ipv6(out: &mut ParsedPacket, bytes: &[u8], base: usize) {
    out.proto_flags |= proto::IPV6;
    if bytes.len() < 40 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated IPv6 header".to_string();
        return;
    }
    let version = bytes[0] >> 4;
    if version != 6 {
        out.proto_flags |= proto::MALFORMED;
        out.summary = "Invalid IPv6 header".to_string();
        return;
    }
    let payload_len = be16(bytes, 4).unwrap_or(0) as usize;
    let mut next_header = bytes[6];
    let hop_limit = bytes[7];
    let src_bytes: [u8; 16] = match bytes[8..24].try_into() {
        Ok(a) => a,
        Err(_) => return,
    };
    let dst_bytes: [u8; 16] = match bytes[24..40].try_into() {
        Ok(a) => a,
        Err(_) => return,
    };
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);
    out.src_ip = Some(IpAddr::V6(src));
    out.dst_ip = Some(IpAddr::V6(dst));

    let declared_end = 40usize.saturating_add(payload_len);
    let end = bytes.len().min(declared_end);
    if declared_end > bytes.len() {
        out.proto_flags |= proto::TRUNCATED;
    }

    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "ipv6.version", 6);
        field(&mut fields, "ipv6.plen", payload_len);
        field(&mut fields, "ipv6.nxt", next_header);
        field(&mut fields, "ipv6.hlim", hop_limit);
        field(&mut fields, "ipv6.src", src);
        field(&mut fields, "ipv6.dst", dst);
        push_layer(out, "IPv6", fields);
    }

    let mut off = 40usize;
    for _ in 0..8 {
        match next_header {
            0 | 43 | 60 => {
                if off + 2 > end {
                    out.proto_flags |= proto::TRUNCATED;
                    out.summary = "Truncated IPv6 extension header".to_string();
                    return;
                }
                let ext_next = bytes[off];
                let ext_len = (bytes[off + 1] as usize + 1) * 8;
                if off + ext_len > end {
                    out.proto_flags |= proto::TRUNCATED;
                    out.summary = "Truncated IPv6 extension header".to_string();
                    return;
                }
                next_header = ext_next;
                off += ext_len;
            }
            51 => {
                if off + 2 > end {
                    out.proto_flags |= proto::TRUNCATED;
                    return;
                }
                let ext_next = bytes[off];
                let ext_len = (bytes[off + 1] as usize + 2) * 4;
                if off + ext_len > end {
                    out.proto_flags |= proto::TRUNCATED;
                    return;
                }
                next_header = ext_next;
                off += ext_len;
            }
            44 => {
                if off + 8 > end {
                    out.proto_flags |= proto::TRUNCATED;
                    return;
                }
                out.proto_flags |= proto::FRAGMENTED;
                out.summary = format!("IPv6 fragment {src} -> {dst}");
                return;
            }
            _ => break,
        }
    }

    if off >= end {
        out.summary = format!("IPv6 {src} -> {dst} nxt={next_header}");
        return;
    }
    parse_transport(out, next_header, &bytes[off..end], base + off, 6);
}

fn parse_transport(
    out: &mut ParsedPacket,
    proto_num: u8,
    payload: &[u8],
    payload_base: usize,
    ip_version: u8,
) {
    match proto_num {
        1 | 58 => parse_icmp(out, payload, payload_base, proto_num == 58),
        6 => parse_tcp(out, payload, payload_base, ip_version),
        17 => parse_udp(out, payload, payload_base, ip_version),
        other => {
            out.transport = Some(TransportProto::Other(other));
            out.summary = format!("IP protocol {other} ({} bytes)", payload.len());
        }
    }
}

fn parse_tcp(out: &mut ParsedPacket, payload: &[u8], payload_base: usize, ip_version: u8) {
    out.proto_flags |= proto::TCP;
    out.transport = Some(TransportProto::Tcp);
    if payload.len() < 20 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated TCP header".to_string();
        return;
    }
    let src_port = be16(payload, 0).unwrap_or(0);
    let dst_port = be16(payload, 2).unwrap_or(0);
    let seq = be32(payload, 4).unwrap_or(0);
    let ack = be32(payload, 8).unwrap_or(0);
    let doff = ((payload[12] >> 4) as usize) * 4;
    let flags = payload[13];
    let window = be16(payload, 14).unwrap_or(0);
    out.src_port = Some(src_port);
    out.dst_port = Some(dst_port);
    out.tcp_seq = Some(seq);
    out.tcp_ack = Some(ack);
    out.tcp_flags = flags;

    let data_end = payload.len();
    let payload_len = if doff >= 20 && doff <= data_end {
        out.l4_payload_offset = payload_base + doff;
        out.l4_payload_len = data_end - doff;
        data_end - doff
    } else {
        if doff < 20 {
            out.proto_flags |= proto::MALFORMED;
        } else {
            out.proto_flags |= proto::TRUNCATED;
        }
        0
    };

    let flags_label = tcp_flags_label(flags);
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "tcp.srcport", src_port);
        field(&mut fields, "tcp.dstport", dst_port);
        field(&mut fields, "tcp.seq", seq);
        field(&mut fields, "tcp.ack", ack);
        field(&mut fields, "tcp.hdr_len", doff);
        field(&mut fields, "tcp.flags", format!("0x{flags:02x}"));
        field(&mut fields, "tcp.flags.str", &flags_label);
        field(&mut fields, "tcp.window_size_value", window);
        field(&mut fields, "tcp.len", payload_len);
        push_layer(out, "TCP", fields);
    }

    out.summary =
        format!("TCP {src_port} -> {dst_port} [{flags_label}] Seq={seq} Len={payload_len}");

    if payload_len > 0 {
        let l4 = &payload[doff..];
        detect_application(out, l4, src_port, dst_port, true, ip_version);
    }
}

fn parse_udp(out: &mut ParsedPacket, payload: &[u8], payload_base: usize, ip_version: u8) {
    out.proto_flags |= proto::UDP;
    out.transport = Some(TransportProto::Udp);
    if payload.len() < 8 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated UDP header".to_string();
        return;
    }
    let src_port = be16(payload, 0).unwrap_or(0);
    let dst_port = be16(payload, 2).unwrap_or(0);
    let udp_len = be16(payload, 4).unwrap_or(0) as usize;
    out.src_port = Some(src_port);
    out.dst_port = Some(dst_port);

    let malformed_len = udp_len < 8;
    let end = if !malformed_len {
        if udp_len > payload.len() {
            out.proto_flags |= proto::TRUNCATED;
        }
        payload.len().min(udp_len)
    } else {
        out.proto_flags |= proto::MALFORMED;
        8
    };
    let payload_len = if malformed_len {
        0
    } else {
        end.saturating_sub(8)
    };
    out.l4_payload_offset = payload_base + 8;
    out.l4_payload_len = payload_len;

    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "udp.srcport", src_port);
        field(&mut fields, "udp.dstport", dst_port);
        field(&mut fields, "udp.length", udp_len);
        field(&mut fields, "udp.payload_len", payload_len);
        push_layer(out, "UDP", fields);
    }

    out.summary = format!("UDP {src_port} -> {dst_port} Len={payload_len}");
    if !malformed_len && payload_len > 0 {
        detect_application(out, &payload[8..end], src_port, dst_port, false, ip_version);
    }
}

fn parse_icmp(out: &mut ParsedPacket, payload: &[u8], payload_base: usize, v6: bool) {
    out.proto_flags |= proto::ICMP;
    out.transport = Some(TransportProto::Icmp);
    if payload.len() < 4 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated ICMP header".to_string();
        return;
    }
    let icmp_type = payload[0];
    let code = payload[1];
    let checksum = be16(payload, 2).unwrap_or(0);
    out.l4_payload_offset = payload_base + 4;
    out.l4_payload_len = payload.len() - 4;
    if !out.meta_only {
        let mut fields = Vec::new();
        field(&mut fields, "icmp.type", icmp_type);
        field(&mut fields, "icmp.code", code);
        field(&mut fields, "icmp.checksum", format!("0x{checksum:04x}"));
        push_layer(out, if v6 { "ICMPv6" } else { "ICMP" }, fields);
    }
    out.summary = match (v6, icmp_type) {
        (false, 8) => "ICMP echo (ping) request".to_string(),
        (false, 0) => "ICMP echo (ping) reply".to_string(),
        (false, 3) => format!("ICMP destination unreachable (code {code})"),
        (false, 11) => "ICMP time exceeded".to_string(),
        (true, 128) => "ICMPv6 echo request".to_string(),
        (true, 129) => "ICMPv6 echo reply".to_string(),
        (true, 135) => "ICMPv6 neighbor solicitation".to_string(),
        (true, 136) => "ICMPv6 neighbor advertisement".to_string(),
        _ => format!(
            "ICMP{} type={icmp_type} code={code}",
            if v6 { "v6" } else { "" }
        ),
    };
}

fn tcp_flags_label(flags: u8) -> String {
    let mut names = Vec::new();
    if flags & 0x02 != 0 {
        names.push("SYN");
    }
    if flags & 0x10 != 0 {
        names.push("ACK");
    }
    if flags & 0x01 != 0 {
        names.push("FIN");
    }
    if flags & 0x04 != 0 {
        names.push("RST");
    }
    if flags & 0x08 != 0 {
        names.push("PSH");
    }
    if flags & 0x20 != 0 {
        names.push("URG");
    }
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// Re-run transport/application parsing after an IPv4 fragment group completes.
pub fn reparse_reassembled(out: &mut ParsedPacket, proto_num: u8, full_l4_payload: &[u8]) {
    out.ipv4_fragment = None;
    parse_transport(out, proto_num, full_l4_payload, 0, 4);
}

struct HttpInfo {
    is_request: bool,
    method: Option<String>,
    uri: Option<String>,
    host: Option<String>,
    status: Option<u16>,
    reason: Option<String>,
}

fn parse_http(payload: &[u8]) -> Option<HttpInfo> {
    if payload.is_empty() {
        return None;
    }
    if payload.starts_with(b"HTTP/") {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(payload) {
            Ok(_) => {}
            Err(_) => return None,
        }
        let status = resp.code?;
        let reason = resp.reason.map(|s| s.to_string());
        let mut host = None;
        for header in resp.headers.iter() {
            if header.name.eq_ignore_ascii_case("Host") {
                host = Some(String::from_utf8_lossy(header.value).trim().to_string());
                break;
            }
        }
        return Some(HttpInfo {
            is_request: false,
            method: None,
            uri: None,
            host,
            status: Some(status),
            reason,
        });
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(payload) {
        Ok(_) => {}
        Err(_) => return None,
    }
    let method = req.method?.to_string();
    let uri = req.path?.to_string();
    let mut host = None;
    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("Host") {
            host = Some(String::from_utf8_lossy(header.value).trim().to_string());
            break;
        }
    }
    Some(HttpInfo {
        is_request: true,
        method: Some(method),
        uri: Some(uri),
        host,
        status: None,
        reason: None,
    })
}

/// Parse a plaintext DNS question name with a bounded compression-pointer walk.
pub fn parse_dns_qname(message: &[u8]) -> Option<(String, u16)> {
    if message.len() < 12 {
        return None;
    }
    let qdcount = be16(message, 4)?;
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut steps = 0usize;
    let mut wire_len = 0usize;
    let mut after_pointer: Option<usize> = None;
    loop {
        steps += 1;
        if steps > 128 {
            return None;
        }
        if pos >= message.len() {
            return None;
        }
        let len = message[pos];
        if len == 0 {
            wire_len = wire_len.saturating_add(1);
            if wire_len > 255 {
                return None;
            }
            pos += 1;
            break;
        }
        match len & 0xc0 {
            0xc0 => {
                if pos + 1 >= message.len() {
                    return None;
                }
                let ptr = (((len & 0x3f) as usize) << 8) | message[pos + 1] as usize;
                if after_pointer.is_none() {
                    after_pointer = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 16 || ptr >= message.len() {
                    return None;
                }
                pos = ptr;
            }
            0x00 => {
                let l = len as usize;
                if l > 63 || pos + 1 + l > message.len() {
                    return None;
                }
                let raw = &message[pos + 1..pos + 1 + l];
                wire_len = wire_len.saturating_add(l + 1);
                if wire_len > 255 {
                    return None;
                }
                let mut label = String::new();
                for &b in raw {
                    if b.is_ascii_graphic() && b != b'.' {
                        label.push(b as char);
                    } else {
                        label.push_str(&format!("\\x{b:02x}"));
                    }
                }
                labels.push(label);
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    let qtype_pos = after_pointer.unwrap_or(pos);
    let qtype = if qtype_pos + 2 <= message.len() {
        be16(message, qtype_pos).unwrap_or(0)
    } else {
        0
    };
    Some((labels.join("."), qtype))
}

fn looks_like_tls(payload: &[u8]) -> bool {
    payload.len() >= 2 && payload[0] == 0x16 && payload[1] == 0x03
}

/// Extract ClientHello SNI and ALPN from a TLS record, tolerating truncation.
pub fn parse_tls_client_hello_metadata(payload: &[u8]) -> (Option<String>, Option<String>) {
    use tls_parser::{
        TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_client_hello_extensions,
        parse_tls_plaintext,
    };

    let mut sni = None;
    let mut alpns: Vec<String> = Vec::new();
    let mut rest = payload;
    let mut records = 0usize;
    while !rest.is_empty() && records < 4 {
        let Ok((remaining, record)) = parse_tls_plaintext(rest) else {
            break;
        };
        if remaining.len() >= rest.len() {
            break;
        }
        for message in record.msg {
            if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)) = message
                && let Some(ext_bytes) = hello.ext
                && let Ok((_, extensions)) = parse_tls_client_hello_extensions(ext_bytes)
            {
                for extension in extensions {
                    match extension {
                        TlsExtension::SNI(names) => {
                            for (_kind, name) in names {
                                if !name.is_empty() {
                                    sni = Some(String::from_utf8_lossy(name).into_owned());
                                    break;
                                }
                            }
                        }
                        TlsExtension::ALPN(protocols) => {
                            for proto in protocols {
                                if !proto.is_empty() {
                                    alpns.push(String::from_utf8_lossy(proto).into_owned());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        rest = remaining;
        records += 1;
    }
    let alpn = if alpns.is_empty() {
        None
    } else {
        Some(alpns.join(","))
    };
    (sni, alpn)
}

fn first_text_line(payload: &[u8]) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let mut end = payload.len().min(256);
    for (i, &b) in payload.iter().enumerate().take(end) {
        if b == b'\n' {
            end = i;
            break;
        }
    }
    let mut line = &payload[..end];
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    if line.is_empty() {
        return None;
    }
    if !line
        .iter()
        .all(|b| b.is_ascii_graphic() || *b == b' ' || *b == b'\t')
    {
        return None;
    }
    Some(String::from_utf8_lossy(line).trim().to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlainApp {
    Ftp,
    Smtp,
}

fn classify_plaintext(line: &str, sport: u16, dport: u16) -> Option<PlainApp> {
    let ftp_port = sport == 21 || dport == 21;
    let smtp_port = matches!(sport, 25 | 587) || matches!(dport, 25 | 587);
    let upper = line.to_ascii_uppercase();
    let first = upper.split_whitespace().next().unwrap_or("");
    let starts_code = first.len() == 3 && first.chars().all(|c| c.is_ascii_digit());

    let smtp_specific = matches!(first, "EHLO" | "HELO" | "MAIL" | "RCPT" | "STARTTLS")
        || upper.starts_with("MAIL FROM")
        || upper.starts_with("RCPT TO");
    let ftp_specific = matches!(
        first,
        "USER"
            | "PASS"
            | "ACCT"
            | "RETR"
            | "STOR"
            | "STOU"
            | "APPE"
            | "LIST"
            | "NLST"
            | "PWD"
            | "CWD"
            | "CDUP"
            | "TYPE"
            | "PASV"
            | "EPSV"
            | "PORT"
            | "EPRT"
            | "SIZE"
            | "MDTM"
            | "DELE"
            | "MKD"
            | "RMD"
            | "RNFR"
            | "RNTO"
            | "FEAT"
            | "SYST"
            | "OPTS"
            | "PBSZ"
            | "PROT"
    ) || line.starts_with("USER ")
        || line.starts_with("PASS ")
        || line.starts_with("RETR ")
        || line.starts_with("STOR ");
    let shared_cmd = matches!(first, "AUTH" | "QUIT" | "NOOP" | "RSET");
    let ftp_resp = starts_code
        && matches!(
            &upper[..3],
            "150" | "200" | "213" | "226" | "227" | "230" | "257" | "331"
        );
    let smtp_resp = starts_code
        && matches!(
            &upper[..3],
            "220" | "221" | "235" | "250" | "334" | "354" | "530" | "535"
        );

    if ftp_port && !smtp_port {
        return Some(PlainApp::Ftp);
    }
    if smtp_port && !ftp_port {
        return Some(PlainApp::Smtp);
    }
    if smtp_specific || smtp_resp {
        return Some(PlainApp::Smtp);
    }
    if ftp_specific || ftp_resp {
        return Some(PlainApp::Ftp);
    }
    if shared_cmd {
        return Some(PlainApp::Smtp);
    }
    None
}

fn detect_application(
    out: &mut ParsedPacket,
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
    is_tcp: bool,
    _ip_version: u8,
) {
    if payload.is_empty() {
        return;
    }

    // DNS on standard / mDNS ports.
    if matches!(src_port, 53 | 5353) || matches!(dst_port, 53 | 5353) {
        let msg = if is_tcp && payload.len() > 2 {
            &payload[2..]
        } else if is_tcp {
            &[][..]
        } else {
            payload
        };
        if msg.len() >= 12 {
            out.proto_flags |= proto::DNS;
            let dns_flags = be16(msg, 2).unwrap_or(0);
            let is_response = dns_flags & 0x8000 != 0;
            let rcode = dns_flags & 0x000f;
            let ancount = be16(msg, 6).unwrap_or(0);
            let mut suffix = String::new();
            if ancount > 0 {
                suffix.push_str(&format!(" (ancount={ancount})"));
            } else if rcode != 0 {
                suffix.push_str(&format!(" (rcode={rcode})"));
            }
            let parsed = parse_dns_qname(msg);
            let mut fields: Vec<(String, String)> = Vec::new();
            if let Some((qname, qtype)) = parsed {
                if !out.meta_only {
                    field(&mut fields, "dns.qry.name", &qname);
                    field(&mut fields, "dns.qry.type", qtype);
                }
                out.dns_qname = Some(qname.clone());
                let kind = if is_response { "response" } else { "query" };
                out.summary = format!("DNS {kind} {qname} type {qtype}{suffix}");
            } else if is_response {
                out.summary = format!("DNS response{suffix}");
            } else {
                out.summary = "DNS".to_string();
            }
            push_layer(out, "DNS", fields);
            return;
        }
    }

    if is_tcp {
        if let Some(http) = parse_http(payload) {
            out.proto_flags |= proto::HTTP;
            let mut fields: Vec<(String, String)> = Vec::new();
            out.http_method = http.method.clone();
            out.http_uri = http.uri.clone();
            out.http_host = http.host.clone();
            out.http_status = http.status;
            if http.is_request {
                if !out.meta_only {
                    field(
                        &mut fields,
                        "http.request.method",
                        http.method.clone().unwrap_or_default(),
                    );
                    field(
                        &mut fields,
                        "http.request.uri",
                        http.uri.clone().unwrap_or_default(),
                    );
                    if let Some(host) = &http.host {
                        field(&mut fields, "http.host", host);
                    }
                }
                out.summary = format!(
                    "HTTP {} {}",
                    http.method.as_deref().unwrap_or(""),
                    http.uri.as_deref().unwrap_or("")
                );
            } else {
                let code = http.status.unwrap_or(0);
                let reason = http.reason.clone().unwrap_or_default();
                if !out.meta_only {
                    field(&mut fields, "http.response.code", code);
                    if let Some(host) = &http.host {
                        field(&mut fields, "http.host", host);
                    }
                }
                out.summary = if reason.is_empty() {
                    format!("HTTP {code}")
                } else {
                    format!("HTTP {code} {reason}")
                };
            }
            push_layer(out, "HTTP", fields);
            return;
        }

        let tls_port = matches!(src_port, 443 | 8443 | 465 | 993 | 995)
            || matches!(dst_port, 443 | 8443 | 465 | 993 | 995);
        let looks_like_other_tls_record =
            tls_port && payload.first().is_some_and(|b| matches!(b, 0x14..=0x18));
        if looks_like_tls(payload) || looks_like_other_tls_record {
            out.proto_flags |= proto::TLS;
            let record_type = payload.first().copied().unwrap_or(0);
            let is_handshake = record_type == 0x16;
            let is_app_data = record_type == 0x17;
            out.tls_application_data = is_app_data;
            // Non-handshake TLS records (application data, alerts, CCS, heartbeat)
            // carry no ClientHello/ServerHello metadata; skip expensive handshake parsing.
            let (ch_opt, sh_opt) = if is_handshake {
                crate::tls::parse_tls_handshake_info(payload)
            } else {
                (None, None)
            };
            let mut fields: Vec<(String, String)> = Vec::new();
            let (sni, alpn) = if ch_opt.is_some() || sh_opt.is_some() {
                let s = ch_opt.as_ref().and_then(|c| c.sni.clone());
                let a = ch_opt
                    .as_ref()
                    .and_then(|c| c.alpn.clone())
                    .or_else(|| sh_opt.as_ref().and_then(|sh| sh.alpn.clone()));
                (s, a)
            } else if is_handshake {
                parse_tls_client_hello_metadata(payload)
            } else {
                (None, None)
            };
            if !out.meta_only {
                if let Some(sni) = &sni {
                    field(&mut fields, "tls.handshake.extensions_server_name", sni);
                }
                if let Some(alpn) = &alpn {
                    field(&mut fields, "tls.alpn", alpn);
                }
            }
            let mut ja3_hash = None;
            if let Some(ch) = &ch_opt
                && let Some(ja3) = &ch.ja3
            {
                if !out.meta_only {
                    field(&mut fields, "tls.ja3", &ja3.hash);
                    field(&mut fields, "tls.ja3_str", &ja3.raw);
                }
                ja3_hash = Some(ja3.hash.clone());
                out.tls_ja3_raw = Some(ja3.raw.clone());
            }
            let mut ja3s_hash = None;
            if let Some(sh) = &sh_opt
                && let Some(ja3s) = &sh.ja3s
            {
                if !out.meta_only {
                    field(&mut fields, "tls.ja3s", &ja3s.hash);
                    field(&mut fields, "tls.ja3s_str", &ja3s.raw);
                    field(
                        &mut fields,
                        "tls.handshake.ciphersuite",
                        format!("0x{:04x}", sh.selected_cipher),
                    );
                }
                ja3s_hash = Some(ja3s.hash.clone());
                out.tls_ja3s_raw = Some(ja3s.raw.clone());
            }
            out.tls_sni = sni.clone();
            out.tls_alpn = alpn.clone();
            out.tls_ja3 = ja3_hash;
            out.tls_ja3s = ja3s_hash;
            out.summary = if !is_handshake {
                match record_type {
                    0x14 => "TLS ChangeCipherSpec".to_string(),
                    0x15 => "TLS Alert".to_string(),
                    0x17 => "TLS Application Data".to_string(),
                    0x18 => "TLS Heartbeat".to_string(),
                    _ => "TLS".to_string(),
                }
            } else if ch_opt.is_some() {
                match (&sni, &alpn) {
                    (Some(s), Some(a)) => format!("TLS ClientHello SNI={s} ALPN={a}"),
                    (Some(s), None) => format!("TLS ClientHello SNI={s}"),
                    (None, Some(a)) => format!("TLS ClientHello ALPN={a}"),
                    (None, None) => "TLS ClientHello".to_string(),
                }
            } else if sh_opt.is_some() {
                match &alpn {
                    Some(a) => format!("TLS ServerHello ALPN={a}"),
                    None => "TLS ServerHello".to_string(),
                }
            } else {
                match (&sni, &alpn) {
                    (Some(s), Some(a)) => format!("TLS ClientHello SNI={s} ALPN={a}"),
                    (Some(s), None) => format!("TLS ClientHello SNI={s}"),
                    (None, Some(a)) => format!("TLS ClientHello ALPN={a}"),
                    (None, None) => "TLS".to_string(),
                }
            };
            push_layer(out, "TLS", fields);
            return;
        }
    }

    if let Some(line) = first_text_line(payload) {
        if let Some(kind) = classify_plaintext(&line, src_port, dst_port) {
            match kind {
                PlainApp::Ftp => {
                    out.proto_flags |= proto::FTP;
                    out.ftp_line = Some(line.clone());
                    if !out.meta_only {
                        let mut fields = Vec::new();
                        field(&mut fields, "ftp.line", &line);
                        push_layer(out, "FTP", fields);
                    }
                    out.summary = format!("FTP {line}");
                }
                PlainApp::Smtp => {
                    out.proto_flags |= proto::SMTP;
                    out.smtp_line = Some(line.clone());
                    if !out.meta_only {
                        let mut fields = Vec::new();
                        field(&mut fields, "smtp.line", &line);
                        push_layer(out, "SMTP", fields);
                    }
                    out.summary = format!("SMTP {line}");
                }
            }
        }
    } else if src_port == 21 || dst_port == 21 {
        out.proto_flags |= proto::FTP;
        out.summary = "FTP data".to_string();
    } else if matches!(src_port, 25 | 587) || matches!(dst_port, 25 | 587) {
        out.proto_flags |= proto::SMTP;
        out.summary = "SMTP data".to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_ethertype_does_not_sniff_raw_ip_by_first_nibble() {
        let mut frame = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x12, 0x34,
        ];
        frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        let parsed = parse_packet(&frame, 1);
        assert_eq!(parsed.proto_flags & proto::IPV4, 0);
        assert_eq!(parsed.src_ip, None);
        assert!(parsed.summary.contains("EtherType 0x1234"));
    }

    #[test]
    fn udp_length_below_header_marks_malformed_and_skips_app_detection() {
        let dns = dns_query_bytes_for_test("example.com");
        let total_len = 20 + 8 + dns.len();
        let mut pkt = vec![0x45, 0x00];
        pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        pkt.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        pkt.extend_from_slice(&53000u16.to_be_bytes());
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&dns);
        let parsed = parse_packet(&pkt, linktype::IPV4);
        assert_ne!(parsed.proto_flags & proto::UDP, 0);
        assert_ne!(parsed.proto_flags & proto::MALFORMED, 0);
        assert_eq!(parsed.l4_payload_len, 0);
        assert_eq!(parsed.proto_flags & proto::DNS, 0);
        assert_eq!(parsed.dns_qname, None);
    }

    fn dns_query_bytes_for_test(name: &str) -> Vec<u8> {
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

    #[test]
    fn dns_qname_wire_length_is_independent_of_escaped_display_length() {
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // 4 labels * (40 raw bytes + 1 length byte) + root = 165 wire bytes,
        // while escaped display text is far longer than 255 bytes.
        for _ in 0..4 {
            msg.push(40);
            msg.extend_from_slice(&[0x01u8; 40]);
        }
        msg.push(0);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        let (name, qtype) = parse_dns_qname(&msg).expect("wire length <= 255 must parse");
        assert_eq!(qtype, 1);
        assert!(name.contains("\\x01"));

        // 4 labels * (63 raw bytes + 1) + root = 257 wire bytes > 255.
        let mut too_long = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for _ in 0..4 {
            too_long.push(63);
            too_long.extend_from_slice(&[b'a'; 63]);
        }
        too_long.push(0);
        too_long.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(parse_dns_qname(&too_long), None);
    }

    #[test]
    fn parses_dns_qname_and_compression_loop_guard() {
        // header (12) + qname "example.com" + qtype A + qclass IN
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let name = [
            7u8, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];
        msg.extend_from_slice(&name);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(parse_dns_qname(&msg), Some(("example.com".to_string(), 1)));

        // Malicious self-pointer must terminate with None.
        let mut looped = vec![0u8; 12];
        looped[4..6].copy_from_slice(&1u16.to_be_bytes());
        looped.extend_from_slice(&[0xc0, 0x0c]);
        assert_eq!(parse_dns_qname(&looped), None);
    }

    #[test]
    fn parses_http_request_metadata() {
        let req = b"GET /admin?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n\r\n";
        let mut out = ParsedPacket::default();
        detect_application(&mut out, req, 50000, 80, true, 4);
        assert_ne!(out.proto_flags & proto::HTTP, 0);
        assert_eq!(out.http_method.as_deref(), Some("GET"));
        assert_eq!(out.http_uri.as_deref(), Some("/admin?x=1"));
        assert_eq!(out.http_host.as_deref(), Some("example.com"));

        let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let mut out2 = ParsedPacket::default();
        detect_application(&mut out2, resp, 80, 50000, true, 4);
        assert_eq!(out2.http_status, Some(404));
    }

    #[test]
    fn parses_tls_client_hello_sni_and_alpn() {
        let hello = build_tls_client_hello("example.org", "h2");
        let mut out = ParsedPacket::default();
        detect_application(&mut out, &hello, 50000, 443, true, 4);
        assert_ne!(out.proto_flags & proto::TLS, 0);
        assert_eq!(out.tls_sni.as_deref(), Some("example.org"));
        assert_eq!(out.tls_alpn.as_deref(), Some("h2"));
    }

    #[test]
    fn tolerates_truncated_tls_and_non_tls() {
        let hello = build_tls_client_hello("example.org", "http/1.1");
        let truncated = &hello[..hello.len() / 2];
        let mut out = ParsedPacket::default();
        detect_application(&mut out, truncated, 50000, 443, true, 4);
        assert_ne!(out.proto_flags & proto::TLS, 0);
        assert_eq!(out.tls_sni, None);

        let mut plain = ParsedPacket::default();
        detect_application(&mut plain, b"not tls at all", 50000, 12345, true, 4);
        assert_eq!(plain.proto_flags & proto::TLS, 0);
    }

    fn build_tls_client_hello(sni: &str, alpn: &str) -> Vec<u8> {
        // extensions body
        let mut sni_entry = Vec::new();
        sni_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_entry.extend_from_slice(sni.as_bytes());
        let mut sni_list = Vec::new();
        sni_list.push(0u8); // host_name
        sni_list.extend_from_slice(&sni_entry);
        let mut sni_ext_data = Vec::new();
        sni_ext_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(&sni_list);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);

        let mut alpn_list = Vec::new();
        alpn_list.push(alpn.len() as u8);
        alpn_list.extend_from_slice(alpn.as_bytes());
        let mut alpn_ext_data = Vec::new();
        alpn_ext_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        alpn_ext_data.extend_from_slice(&alpn_list);
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext_data);

        let mut ch = Vec::new();
        ch.extend_from_slice(&0x0303u16.to_be_bytes()); // version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher len
        ch.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        ch.push(1); // comp len
        ch.push(0); // null comp
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let l = ch.len();
        handshake.push(((l >> 16) & 0xff) as u8);
        handshake.push(((l >> 8) & 0xff) as u8);
        handshake.push((l & 0xff) as u8);
        handshake.extend_from_slice(&ch);

        let mut record = Vec::new();
        record.push(0x16); // handshake
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn raw_ipv4_228_and_ipv6_229_parse_and_control_chars_sanitized() {
        let mut v4 = vec![0x45, 0x00, 0x00, 0x14, 0, 0, 0x40, 0, 64, 6, 0, 0];
        v4.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        let parsed_v4 = parse_packet(&v4, linktype::IPV4);
        assert_ne!(parsed_v4.proto_flags & proto::IPV4, 0);
        assert_eq!(parsed_v4.proto_flags & proto::MALFORMED, 0);

        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        v6.extend_from_slice(&[0u8; 32]);
        let parsed_v6 = parse_packet(&v6, linktype::IPV6);
        assert_ne!(parsed_v6.proto_flags & proto::IPV6, 0);
        assert_eq!(parsed_v6.proto_flags & proto::MALFORMED, 0);

        let unk = parse_packet(&[0xde, 0xad, 0xbe, 0xef], 999);
        assert_ne!(unk.proto_flags & proto::MALFORMED, 0);
        assert!(unk.summary.starts_with("Unsupported link type "));

        let escaped = crate::model::sanitize_terminal_inline("hi\x1b]0;pwn\x07\n");
        assert!(!escaped.contains('\x1b'));
        assert!(!escaped.contains('\x07'));
        assert!(!escaped.contains('\n'));
        assert!(escaped.contains("\\x1b"));
    }

    fn classic_can_frame(can_id: u32, data: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(8 + data.len());
        f.extend_from_slice(&can_id.to_be_bytes());
        f.push(data.len() as u8);
        f.extend_from_slice(&[0, 0, 0]);
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn parses_socketcan_classic_fd_and_sll_wrapped_frames() {
        let classic = classic_can_frame(0x123, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let info = parse_socketcan_frame(&classic).unwrap();
        assert_eq!(info.can_id, 0x123);
        assert!(!info.is_extended && !info.is_fd && !info.is_rtr && !info.is_err);
        assert_eq!(info.data, vec![1, 2, 3, 4, 5, 6, 7, 8]);

        let parsed = parse_packet(&classic, linktype::CAN_SOCKETCAN);
        assert_eq!(parsed.proto_flags & proto::MALFORMED, 0);
        assert_eq!(parsed.summary, "CAN 0x123 [8] 01 02 03 04 05 06 07 08");
        let can = parsed.can.as_ref().unwrap();
        assert_eq!(can.can_id, 0x123);
        assert!(parsed.layers.iter().any(|l| l.name == "SocketCAN"
            && l.fields.iter().any(|(k, v)| k == "can.id" && v == "0x123")));

        // Extended 29-bit CAN-FD frame with BRS flag and 16 data bytes.
        let raw_id = 0x8000_0000u32 | 0x18FE_F100;
        let mut fd = Vec::with_capacity(8 + 16);
        fd.extend_from_slice(&raw_id.to_be_bytes());
        fd.push(16);
        fd.extend_from_slice(&[0x05, 0, 0]); // FD+FDF (0x04) + BRS (0x01)
        for i in 0..16u8 {
            fd.push(i);
        }
        let parsed_fd = parse_packet(&fd, linktype::CAN_SOCKETCAN);
        let info_fd = parsed_fd.can.as_ref().unwrap();
        assert_eq!(info_fd.can_id, 0x18FE_F100);
        assert!(info_fd.is_extended && info_fd.is_fd && info_fd.fd_brs && !info_fd.fd_esi);
        assert_eq!(info_fd.dlc, 16);
        assert_eq!(info_fd.data.len(), 16);
        assert!(
            parsed_fd
                .summary
                .starts_with("CAN-FD 0x18FEF100 (EXT) [16] 00 01")
        );
        assert!(parsed_fd.layers.iter().any(|l| l.name == "CAN-FD"));

        // Truncated header must not panic and must not be labeled unsupported.
        let truncated = parse_packet(&[0u8; 4], linktype::CAN_SOCKETCAN);
        assert_ne!(truncated.proto_flags & proto::TRUNCATED, 0);
        assert!(truncated.can.is_none());

        // Linux SLL (113) with protocol 0x000C wraps a SocketCAN payload.
        let mut sll = vec![0u8; 16];
        sll[14] = 0x00;
        sll[15] = 0x0c;
        sll.extend_from_slice(&classic);
        let parsed_sll = parse_packet(&sll, linktype::LINUX_SLL);
        assert_eq!(parsed_sll.can.as_ref().map(|c| c.can_id), Some(0x123));
        assert!(parsed_sll.summary.starts_with("CAN 0x123"));
    }

    #[test]
    fn indexes_synthetic_socketcan_pcap() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&(linktype::CAN_SOCKETCAN as u32).to_le_bytes());
        let classic = classic_can_frame(0x123, &[1, 2, 3, 4]);
        let fd = {
            let raw_id = 0x8000_0000u32 | 0x18FE_F100;
            let mut f = Vec::new();
            f.extend_from_slice(&raw_id.to_be_bytes());
            f.push(12);
            f.extend_from_slice(&[0x04, 0, 0]);
            f.extend_from_slice(&[0u8; 12]);
            f
        };
        for (i, pkt) in [classic, fd].iter().enumerate() {
            pcap.extend_from_slice(&(i as u32).to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(pkt);
        }
        let path = std::env::temp_dir().join(format!(
            "fw_proto_can_{}_{}.pcap",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, &pcap).unwrap();
        let idx =
            crate::reader::index_capture(&path, &crate::model::ReassemblyConfig::default(), |_| {})
                .unwrap();
        assert_eq!(idx.packets.len(), 2);
        assert!(idx.stats.has_can);
        assert_eq!(idx.stats.unsupported_linktype_count, 0);
        assert_eq!(idx.packet_protocol_label(0), "CAN");
        assert_eq!(idx.packet_protocol_label(1), "CAN");
        let detail = idx.read_packet_detail(1).unwrap();
        assert!(detail.layers.iter().any(|l| l.name == "CAN-FD"));
        let _ = std::fs::remove_file(&path);
    }
}
