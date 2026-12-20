//! Link/network/transport/application protocol parsing for the pure-Rust engine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{PacketLayer, TransportProto, proto};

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

/// Unified parsed view shared by the indexer, detail view, and filter engine.
#[derive(Clone, Debug, Default)]
pub struct ParsedPacket {
    pub proto_flags: u16,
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
    pub ftp_line: Option<String>,
    pub smtp_line: Option<String>,
    pub summary: String,
    pub layers: Vec<PacketLayer>,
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

fn mac_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn push_layer(out: &mut ParsedPacket, name: &str, fields: Vec<(String, String)>) {
    out.layers.push(PacketLayer {
        name: name.to_string(),
        fields,
    });
}

fn field(pairs: &mut Vec<(String, String)>, key: &str, value: impl ToString) {
    pairs.push((key.to_string(), value.to_string()));
}

/// Parse one captured packet using the specified link-layer type.
pub fn parse_packet(bytes: &[u8], link_type: u16) -> ParsedPacket {
    let mut out = ParsedPacket::default();
    match link_type {
        1 => parse_ethernet(&mut out, bytes),
        0 => parse_loopback(&mut out, bytes),
        101 => parse_raw_ip(&mut out, bytes),
        113 => parse_linux_sll(&mut out, bytes),
        276 => parse_linux_sll2(&mut out, bytes),
        105 => {
            out.proto_flags |= proto::WIRELESS_80211;
            parse_ieee80211(&mut out, bytes, false);
        }
        127 => {
            out.proto_flags |= proto::WIRELESS_80211;
            parse_ieee80211(&mut out, bytes, true);
        }
        195 | 200 | 201 | 254 => {
            out.proto_flags |= proto::BLUETOOTH;
            let mut fields = Vec::new();
            field(&mut fields, "link_type", link_type);
            field(&mut fields, "length", bytes.len());
            if let Some(&first) = bytes.first() {
                field(&mut fields, "hci.packet_type", format!("0x{first:02x}"));
            }
            push_layer(&mut out, "Bluetooth HCI", fields);
            out.summary = format!("Bluetooth HCI ({} bytes)", bytes.len());
        }
        189 | 220 | 249 => {
            let mut fields = Vec::new();
            field(&mut fields, "link_type", link_type);
            field(&mut fields, "length", bytes.len());
            push_layer(&mut out, "USB", fields);
            out.summary = format!("USB capture ({} bytes, linktype {link_type})", bytes.len());
        }
        _ => {
            if bytes.first().is_some_and(|b| matches!(b >> 4, 4 | 6)) {
                parse_raw_ip(&mut out, bytes);
            } else {
                out.proto_flags |= proto::MALFORMED;
                out.summary = format!("Unsupported link type {link_type}");
            }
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
    let dst = mac_string(&bytes[0..6]);
    let src = mac_string(&bytes[6..12]);
    let mut fields = Vec::new();
    field(&mut fields, "eth.dst", &dst);
    field(&mut fields, "eth.src", &src);
    let mut ethertype = be16(bytes, 12).unwrap_or(0);
    let mut offset = 14usize;
    for _ in 0..3 {
        if matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) && bytes.len() >= offset + 4 {
            let tci = be16(bytes, offset).unwrap_or(0);
            let inner = be16(bytes, offset + 2).unwrap_or(0);
            let mut vf = Vec::new();
            field(&mut vf, "vlan.id", tci & 0x0fff);
            field(&mut vf, "vlan.tci", format!("0x{tci:04x}"));
            push_layer(out, "802.1Q VLAN", vf);
            ethertype = inner;
            offset += 4;
        } else {
            break;
        }
    }
    field(&mut fields, "eth.type", format!("0x{ethertype:04x}"));
    push_layer(out, "Ethernet II", fields);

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
            if bytes.first().is_some_and(|b| matches!(b >> 4, 4 | 6)) {
                parse_raw_ip_at(out, bytes, base);
            } else {
                out.summary = format!("EtherType 0x{ethertype:04x}");
            }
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
    let mut fields = Vec::new();
    field(&mut fields, "loopback.family", family);
    push_layer(out, "BSD Loopback", fields);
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
    let mut fields = Vec::new();
    field(&mut fields, "sll.pkttype", be16(bytes, 0).unwrap_or(0));
    field(&mut fields, "sll.hatype", be16(bytes, 2).unwrap_or(0));
    field(&mut fields, "sll.halen", be16(bytes, 4).unwrap_or(0));
    field(&mut fields, "sll.protocol", format!("0x{protocol:04x}"));
    push_layer(out, "Linux cooked SLL", fields);
    dispatch_ethertype(out, protocol, &bytes[16..], 16);
}

fn parse_linux_sll2(out: &mut ParsedPacket, bytes: &[u8]) {
    if bytes.len() < 20 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated Linux SLL2 header".to_string();
        return;
    }
    let protocol = be16(bytes, 0).unwrap_or(0);
    let mut fields = Vec::new();
    field(&mut fields, "sll2.protocol", format!("0x{protocol:04x}"));
    field(&mut fields, "sll2.ifindex", be32(bytes, 4).unwrap_or(0));
    field(&mut fields, "sll2.hatype", be16(bytes, 8).unwrap_or(0));
    field(&mut fields, "sll2.pkttype", bytes[10]);
    field(&mut fields, "sll2.halen", bytes[11]);
    push_layer(out, "Linux cooked SLL2", fields);
    dispatch_ethertype(out, protocol, &bytes[20..], 20);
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

fn parse_ieee80211(out: &mut ParsedPacket, bytes: &[u8], radiotap: bool) {
    let mut start = 0usize;
    if radiotap {
        if bytes.len() < 8 || bytes[0] != 0 {
            out.proto_flags |= proto::TRUNCATED;
            out.summary = "Truncated Radiotap header".to_string();
            return;
        }
        let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        if len < 8 || len > bytes.len() {
            out.proto_flags |= proto::TRUNCATED;
            out.summary = "Invalid Radiotap length".to_string();
            return;
        }
        start = len;
    }
    let frame = &bytes[start..];
    if frame.len() < 2 {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated 802.11 frame".to_string();
        return;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let frame_type = (fc >> 2) & 0x3;
    let subtype = (fc >> 4) & 0xf;
    let flags = (fc >> 8) as u8;
    let to_ds = flags & 0x01 != 0;
    let from_ds = flags & 0x02 != 0;
    let protected = flags & 0x40 != 0;

    let mut fields = Vec::new();
    field(&mut fields, "wlan.fc_type", frame_type);
    field(&mut fields, "wlan.fc_subtype", subtype);
    field(&mut fields, "wlan.flags", format!("0x{flags:02x}"));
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
        header_len += 2; // QoS control
        if flags & 0x80 != 0 {
            header_len += 4; // HT control (Order bit)
        }
    }
    if frame.len() < header_len {
        out.proto_flags |= proto::TRUNCATED;
        out.summary = "Truncated 802.11 data header".to_string();
        return;
    }
    let l3 = &frame[header_len..];
    if l3.len() >= 8 && l3[0] == 0xaa && l3[1] == 0xaa && l3[2] == 0x03 {
        let ethertype = be16(l3, 6).unwrap_or(0);
        let base = start + header_len + 8;
        dispatch_ethertype(out, ethertype, &l3[8..], base);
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
    let mut fields = Vec::new();
    field(&mut fields, "arp.hardware_type", htype);
    field(&mut fields, "arp.protocol_type", format!("0x{ptype:04x}"));
    field(&mut fields, "arp.opcode", op);
    let mut summary_op = match op {
        1 => "request".to_string(),
        2 => "reply".to_string(),
        other => format!("op {other}"),
    };
    if ptype == 0x0800 && hlen == 6 && plen == 4 && bytes.len() >= 8 + 2 * (hlen + plen) {
        let sha = mac_string(&bytes[8..14]);
        let spa = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]);
        let tha = mac_string(&bytes[18..24]);
        let tpa = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
        field(&mut fields, "arp.src.hw_mac", &sha);
        field(&mut fields, "arp.src.proto_ipv4", spa);
        field(&mut fields, "arp.dst.hw_mac", &tha);
        field(&mut fields, "arp.dst.proto_ipv4", tpa);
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

    let mut fields = Vec::new();
    field(&mut fields, "ipv6.version", 6);
    field(&mut fields, "ipv6.plen", payload_len);
    field(&mut fields, "ipv6.nxt", next_header);
    field(&mut fields, "ipv6.hlim", hop_limit);
    field(&mut fields, "ipv6.src", src);
    field(&mut fields, "ipv6.dst", dst);
    push_layer(out, "IPv6", fields);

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

    let mut fields = Vec::new();
    field(&mut fields, "tcp.srcport", src_port);
    field(&mut fields, "tcp.dstport", dst_port);
    field(&mut fields, "tcp.seq", seq);
    field(&mut fields, "tcp.ack", ack);
    field(&mut fields, "tcp.hdr_len", doff);
    field(&mut fields, "tcp.flags", format!("0x{flags:02x}"));
    field(&mut fields, "tcp.flags.str", tcp_flags_label(flags));
    field(&mut fields, "tcp.window_size_value", window);
    field(&mut fields, "tcp.len", payload_len);
    push_layer(out, "TCP", fields);

    out.summary = format!(
        "TCP {src_port} -> {dst_port} [{}] Seq={seq} Len={payload_len}",
        tcp_flags_label(flags)
    );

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

    let end = if udp_len >= 8 {
        if udp_len > payload.len() {
            out.proto_flags |= proto::TRUNCATED;
        }
        payload.len().min(udp_len)
    } else {
        payload.len()
    };
    let payload_len = end.saturating_sub(8);
    out.l4_payload_offset = payload_base + 8;
    out.l4_payload_len = payload_len;

    let mut fields = Vec::new();
    field(&mut fields, "udp.srcport", src_port);
    field(&mut fields, "udp.dstport", dst_port);
    field(&mut fields, "udp.length", udp_len);
    field(&mut fields, "udp.payload_len", payload_len);
    push_layer(out, "UDP", fields);

    out.summary = format!("UDP {src_port} -> {dst_port} Len={payload_len}");
    if payload_len > 0 {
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
    let mut fields = Vec::new();
    field(&mut fields, "icmp.type", icmp_type);
    field(&mut fields, "icmp.code", code);
    field(&mut fields, "icmp.checksum", format!("0x{checksum:04x}"));
    push_layer(out, if v6 { "ICMPv6" } else { "ICMP" }, fields);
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
                let mut label = String::new();
                for &b in raw {
                    if b.is_ascii_graphic() && b != b'.' {
                        label.push(b as char);
                    } else {
                        label.push_str(&format!("\\x{b:02x}"));
                    }
                }
                labels.push(label);
                let total: usize = labels.iter().map(|s| s.len() + 1).sum();
                if total > 255 {
                    return None;
                }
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
            let mut fields = Vec::new();
            if let Some((qname, qtype)) = parsed {
                field(&mut fields, "dns.qry.name", &qname);
                field(&mut fields, "dns.qry.type", qtype);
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
            let mut fields = Vec::new();
            out.http_method = http.method.clone();
            out.http_uri = http.uri.clone();
            out.http_host = http.host.clone();
            out.http_status = http.status;
            if http.is_request {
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
                out.summary = format!(
                    "HTTP {} {}",
                    http.method.as_deref().unwrap_or(""),
                    http.uri.as_deref().unwrap_or("")
                );
            } else {
                let code = http.status.unwrap_or(0);
                let reason = http.reason.clone().unwrap_or_default();
                field(&mut fields, "http.response.code", code);
                if let Some(host) = &http.host {
                    field(&mut fields, "http.host", host);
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
            let (sni, alpn) = parse_tls_client_hello_metadata(payload);
            let mut fields = Vec::new();
            if let Some(sni) = &sni {
                field(&mut fields, "tls.handshake.extensions_server_name", sni);
            }
            if let Some(alpn) = &alpn {
                field(&mut fields, "tls.alpn", alpn);
            }
            out.tls_sni = sni.clone();
            out.tls_alpn = alpn.clone();
            out.summary = match (&sni, &alpn) {
                (Some(s), Some(a)) => format!("TLS ClientHello SNI={s} ALPN={a}"),
                (Some(s), None) => format!("TLS ClientHello SNI={s}"),
                (None, Some(a)) => format!("TLS ClientHello ALPN={a}"),
                (None, None) => "TLS".to_string(),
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
                    let mut fields = Vec::new();
                    field(&mut fields, "ftp.line", &line);
                    push_layer(out, "FTP", fields);
                    out.summary = format!("FTP {line}");
                }
                PlainApp::Smtp => {
                    out.proto_flags |= proto::SMTP;
                    out.smtp_line = Some(line.clone());
                    let mut fields = Vec::new();
                    field(&mut fields, "smtp.line", &line);
                    push_layer(out, "SMTP", fields);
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
}
