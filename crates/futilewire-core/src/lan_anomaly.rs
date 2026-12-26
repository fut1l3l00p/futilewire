//! Pure-Rust L2–L3 LAN anomaly detection:
//! - ARP spoofing / MAC flips / gratuitous ARP floods / gateway highlighting
//! - Rogue DHCPv4 servers (BOOTP magic cookie + bounded TLV option loop)
//! - ICMP Redirect (Type 5, Codes 0..=3)

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::model::{CaptureIndex, proto};

pub const MAX_ARP_IPS: usize = 16_384;
pub const MAX_MACS_PER_IP: usize = 8;
pub const MAX_DHCP_SERVERS: usize = 64;
pub const MAX_ICMP_REDIRECTS: usize = 4_096;
pub const GRATUITOUS_ARP_FLOOD_THRESHOLD: u64 = 10;

const ETHERNET_LINKTYPE: u16 = 1;
const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpAnomalyEntry {
    pub ip: String,
    pub macs: Vec<String>,
    pub mac_changes: u64,
    pub gratuitous_count: u64,
    pub is_gateway_hint: bool,
    pub is_spoof_suspected: bool,
    pub first_frame: u32,
    pub last_frame: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpServerEntry {
    pub server_ip: String,
    pub server_mac: String,
    pub offer_count: u64,
    pub ack_count: u64,
    pub router_ips: Vec<String>,
    pub dns_ips: Vec<String>,
    pub first_frame: u32,
    pub last_frame: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpRedirectEntry {
    pub src_ip: String,
    pub dst_ip: String,
    pub gateway_ip: String,
    pub code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_dst_ip: Option<String>,
    pub count: u64,
    pub first_frame: u32,
    pub last_frame: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanAnomalyReport {
    pub arp_anomalies: Vec<ArpAnomalyEntry>,
    pub arp_ips_tracked: usize,
    pub arp_spoof_count: usize,
    pub dhcp_servers: Vec<DhcpServerEntry>,
    pub rogue_dhcp_suspected: bool,
    pub observed_gateway_ips: Vec<String>,
    pub icmp_redirects: Vec<IcmpRedirectEntry>,
    pub truncated: bool,
    pub arp_truncated: bool,
    pub dhcp_truncated: bool,
    pub icmp_truncated: bool,
    pub read_errors: u64,
    pub notes: Vec<String>,
}

fn format_mac(b: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn is_ignored_mac(m: [u8; 6]) -> bool {
    m == [0, 0, 0, 0, 0, 0] || m == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] || (m[0] & 0x01) != 0
}

fn strip_ethernet_and_vlans(frame: &[u8]) -> Option<([u8; 6], u16, &[u8])> {
    if frame.len() < 14 {
        return None;
    }
    let src_mac: [u8; 6] = frame[6..12].try_into().ok()?;
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    // Strip at most 2 stacked 802.1Q / 802.1ad VLAN tags.
    for _ in 0..2 {
        if matches!(ethertype, 0x8100 | 0x88a8) {
            if frame.len() < offset + 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }
    Some((src_mac, ethertype, &frame[offset..]))
}

struct ArpTrack {
    macs: Vec<[u8; 6]>,
    last_mac: [u8; 6],
    mac_changes: u64,
    gratuitous_count: u64,
    first_frame: u32,
    last_frame: u32,
}

struct DhcpServerTrack {
    offer_count: u64,
    ack_count: u64,
    routers: BTreeSet<Ipv4Addr>,
    dns: BTreeSet<Ipv4Addr>,
    first_frame: u32,
    last_frame: u32,
}

#[derive(Default)]
struct ParsedDhcpInfo {
    msg_type: Option<u8>,
    server_id: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
}

fn parse_dhcpv4_options(udp_payload: &[u8]) -> Option<ParsedDhcpInfo> {
    if udp_payload.len() < 240 {
        return None;
    }
    if udp_payload[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let opts = &udp_payload[240..];
    let mut info = ParsedDhcpInfo::default();
    let mut pos = 0usize;
    while pos < opts.len() {
        let opt = opts[pos];
        if opt == 0 {
            // Pad
            pos += 1;
            continue;
        }
        if opt == 255 {
            // End
            break;
        }
        if pos + 1 >= opts.len() {
            break;
        }
        let len = opts[pos + 1] as usize;
        if len == 0 {
            // Guard against zero-length non-pad/end malformed options without looping.
            pos += 2;
            continue;
        }
        let data_start = pos + 2;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end > opts.len() {
            break;
        }
        let data = &opts[data_start..data_end];
        match opt {
            53 if len >= 1 => {
                info.msg_type = Some(data[0]);
            }
            54 if len == 4 => {
                info.server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            3 if len >= 4 && len.is_multiple_of(4) => {
                for chunk in data.as_chunks::<4>().0.iter().take(8) {
                    info.routers
                        .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            6 if len >= 4 && len.is_multiple_of(4) => {
                for chunk in data.as_chunks::<4>().0.iter().take(8) {
                    info.dns
                        .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            _ => {}
        }
        pos = data_end;
    }
    Some(info)
}

fn is_default_gateway_heuristic(ip: Ipv4Addr) -> bool {
    let last = ip.octets()[3];
    last == 1 || last == 254
}

/// Analyze Ethernet captures for ARP spoofing, Rogue DHCPv4, and ICMP Redirect anomalies.
/// Uses a single read-only streaming file handle with strict bounds and zero panics on malformed input.
pub fn analyze_lan_anomalies(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> LanAnomalyReport {
    analyze_lan_anomalies_with_limits(
        index,
        cancel,
        MAX_ARP_IPS,
        MAX_DHCP_SERVERS,
        MAX_ICMP_REDIRECTS,
    )
}

fn analyze_lan_anomalies_with_limits(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
    max_arp_ips: usize,
    max_dhcp_servers: usize,
    max_icmp_redirects: usize,
) -> LanAnomalyReport {
    let mut arp_map: HashMap<Ipv4Addr, ArpTrack> = HashMap::new();
    let mut dhcp_map: HashMap<(Ipv4Addr, [u8; 6]), DhcpServerTrack> = HashMap::new();
    let mut dhcp_routers: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut icmp_map: HashMap<(Ipv4Addr, Ipv4Addr, Ipv4Addr, u8), IcmpRedirectEntry> =
        HashMap::new();

    let mut arp_truncated = false;
    let mut dhcp_truncated = false;
    let mut icmp_truncated = false;
    let mut read_errors = 0u64;
    let mut notes = Vec::new();

    let needs_scan = index.packets.iter().any(|r| {
        r.link_type == ETHERNET_LINKTYPE
            && (r.proto_flags & (proto::ARP | proto::UDP | proto::ICMP) != 0)
    });

    if !needs_scan {
        return LanAnomalyReport::default();
    }

    let mut file = match File::open(&index.path) {
        Ok(f) => f,
        Err(_) => {
            return LanAnomalyReport {
                read_errors: 1,
                notes: vec!["无法只读打开抓包文件以执行 L2–L3 内网异常扫描。".to_string()],
                ..Default::default()
            };
        }
    };

    for (idx, rec) in index.packets.iter().enumerate() {
        if (idx & 0x3ff) == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            notes.push("扫描已取消，返回部分结果。".to_string());
            break;
        }
        if rec.link_type != ETHERNET_LINKTYPE {
            continue;
        }
        if rec.proto_flags & (proto::ARP | proto::UDP | proto::ICMP) == 0 {
            continue;
        }
        let raw = match index.read_packet_bytes_from(&mut file, idx) {
            Ok(b) => b,
            Err(_) => {
                read_errors = read_errors.saturating_add(1);
                continue;
            }
        };
        let Some((eth_src_mac, ethertype, l3)) = strip_ethernet_and_vlans(&raw) else {
            continue;
        };
        let frame_1b = (idx as u32).saturating_add(1);

        match ethertype {
            // ARP (IPv4 over Ethernet)
            0x0806 => {
                if l3.len() < 28 {
                    continue;
                }
                let htype = u16::from_be_bytes([l3[0], l3[1]]);
                let ptype = u16::from_be_bytes([l3[2], l3[3]]);
                let hlen = l3[4];
                let plen = l3[5];
                if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
                    continue;
                }
                let sender_mac: [u8; 6] = match l3[8..14].try_into() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let sender_ip = Ipv4Addr::new(l3[14], l3[15], l3[16], l3[17]);
                let target_ip = Ipv4Addr::new(l3[24], l3[25], l3[26], l3[27]);

                if is_ignored_mac(sender_mac) || sender_ip == Ipv4Addr::UNSPECIFIED {
                    continue;
                }
                let is_gratuitous = sender_ip == target_ip;

                if let Some(entry) = arp_map.get_mut(&sender_ip) {
                    if entry.last_mac != sender_mac {
                        entry.mac_changes = entry.mac_changes.saturating_add(1);
                        entry.last_mac = sender_mac;
                    }
                    if !entry.macs.contains(&sender_mac) && entry.macs.len() < MAX_MACS_PER_IP {
                        entry.macs.push(sender_mac);
                    }
                    if is_gratuitous {
                        entry.gratuitous_count = entry.gratuitous_count.saturating_add(1);
                    }
                    if frame_1b < entry.first_frame {
                        entry.first_frame = frame_1b;
                    }
                    if frame_1b > entry.last_frame {
                        entry.last_frame = frame_1b;
                    }
                } else if arp_map.len() < max_arp_ips {
                    arp_map.insert(
                        sender_ip,
                        ArpTrack {
                            macs: vec![sender_mac],
                            last_mac: sender_mac,
                            mac_changes: 0,
                            gratuitous_count: u64::from(is_gratuitous),
                            first_frame: frame_1b,
                            last_frame: frame_1b,
                        },
                    );
                } else {
                    arp_truncated = true;
                }
            }
            // IPv4
            0x0800 => {
                if l3.len() < 20 || (l3[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((l3[0] & 0x0f) as usize) * 4;
                if ihl < 20 || l3.len() < ihl {
                    continue;
                }
                let total_len = (u16::from_be_bytes([l3[2], l3[3]]) as usize).min(l3.len());
                if total_len < ihl {
                    continue;
                }
                let src_ip = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]);
                let dst_ip = Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]);
                let l4 = &l3[ihl..total_len];
                match l3[9] {
                    // UDP -> check DHCPv4 (67/68)
                    17 => {
                        if l4.len() < 8 {
                            continue;
                        }
                        let sport = u16::from_be_bytes([l4[0], l4[1]]);
                        let dport = u16::from_be_bytes([l4[2], l4[3]]);
                        if !matches!((sport, dport), (67, 68) | (68, 67) | (67, 67)) {
                            continue;
                        }
                        let udp_len = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
                        if udp_len < 8 {
                            continue;
                        }
                        let Some(info) = parse_dhcpv4_options(&l4[8..udp_len]) else {
                            continue;
                        };
                        let Some(msg_type) = info.msg_type else {
                            continue;
                        };
                        if !matches!(msg_type, 2 | 5) {
                            continue;
                        }
                        let server_ip = info.server_id.unwrap_or(src_ip);
                        for &r in &info.routers {
                            if dhcp_routers.len() < 128 {
                                dhcp_routers.insert(r);
                            }
                        }
                        let key = (server_ip, eth_src_mac);
                        if let Some(entry) = dhcp_map.get_mut(&key) {
                            if msg_type == 2 {
                                entry.offer_count = entry.offer_count.saturating_add(1);
                            } else {
                                entry.ack_count = entry.ack_count.saturating_add(1);
                            }
                            for r in info.routers {
                                if entry.routers.len() < 8 {
                                    entry.routers.insert(r);
                                }
                            }
                            for d in info.dns {
                                if entry.dns.len() < 8 {
                                    entry.dns.insert(d);
                                }
                            }
                            if frame_1b < entry.first_frame {
                                entry.first_frame = frame_1b;
                            }
                            if frame_1b > entry.last_frame {
                                entry.last_frame = frame_1b;
                            }
                        } else if dhcp_map.len() < max_dhcp_servers {
                            dhcp_map.insert(
                                key,
                                DhcpServerTrack {
                                    offer_count: u64::from(msg_type == 2),
                                    ack_count: u64::from(msg_type == 5),
                                    routers: info.routers.into_iter().take(8).collect(),
                                    dns: info.dns.into_iter().take(8).collect(),
                                    first_frame: frame_1b,
                                    last_frame: frame_1b,
                                },
                            );
                        } else {
                            dhcp_truncated = true;
                        }
                    }
                    // ICMP Redirect (Type 5, Codes 0..=3)
                    1 => {
                        if l4.len() < 8 || l4[0] != 5 || l4[1] > 3 {
                            continue;
                        }
                        let code = l4[1];
                        let gw_ip = Ipv4Addr::new(l4[4], l4[5], l4[6], l4[7]);
                        let inner_dst = if l4.len() >= 28 && (l4[8] >> 4) == 4 {
                            Some(Ipv4Addr::new(l4[24], l4[25], l4[26], l4[27]).to_string())
                        } else {
                            None
                        };
                        let key = (src_ip, dst_ip, gw_ip, code);
                        if let Some(entry) = icmp_map.get_mut(&key) {
                            entry.count = entry.count.saturating_add(1);
                            if entry.inner_dst_ip.is_none() {
                                entry.inner_dst_ip = inner_dst;
                            }
                            if frame_1b < entry.first_frame {
                                entry.first_frame = frame_1b;
                            }
                            if frame_1b > entry.last_frame {
                                entry.last_frame = frame_1b;
                            }
                        } else if icmp_map.len() < max_icmp_redirects {
                            icmp_map.insert(
                                key,
                                IcmpRedirectEntry {
                                    src_ip: src_ip.to_string(),
                                    dst_ip: dst_ip.to_string(),
                                    gateway_ip: gw_ip.to_string(),
                                    code,
                                    inner_dst_ip: inner_dst,
                                    count: 1,
                                    first_frame: frame_1b,
                                    last_frame: frame_1b,
                                },
                            );
                        } else {
                            icmp_truncated = true;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let arp_ips_tracked = arp_map.len();
    let mut arp_anomalies: Vec<ArpAnomalyEntry> = arp_map
        .into_iter()
        .filter_map(|(ip, track)| {
            let is_gateway_hint = dhcp_routers.contains(&ip) || is_default_gateway_heuristic(ip);
            let is_spoof_suspected =
                track.macs.len() >= 2 || track.gratuitous_count >= GRATUITOUS_ARP_FLOOD_THRESHOLD;
            if is_spoof_suspected {
                Some(ArpAnomalyEntry {
                    ip: ip.to_string(),
                    macs: track.macs.into_iter().map(format_mac).collect(),
                    mac_changes: track.mac_changes,
                    gratuitous_count: track.gratuitous_count,
                    is_gateway_hint,
                    is_spoof_suspected,
                    first_frame: track.first_frame,
                    last_frame: track.last_frame,
                })
            } else {
                None
            }
        })
        .collect();
    arp_anomalies.sort_by(|a, b| {
        b.is_gateway_hint
            .cmp(&a.is_gateway_hint)
            .then_with(|| b.mac_changes.cmp(&a.mac_changes))
            .then_with(|| b.gratuitous_count.cmp(&a.gratuitous_count))
            .then_with(|| a.first_frame.cmp(&b.first_frame))
    });
    let arp_spoof_count = arp_anomalies.len();

    let mut dhcp_servers: Vec<DhcpServerEntry> = dhcp_map
        .into_iter()
        .map(|((server_ip, mac), track)| DhcpServerEntry {
            server_ip: server_ip.to_string(),
            server_mac: format_mac(mac),
            offer_count: track.offer_count,
            ack_count: track.ack_count,
            router_ips: track.routers.into_iter().map(|ip| ip.to_string()).collect(),
            dns_ips: track.dns.into_iter().map(|ip| ip.to_string()).collect(),
            first_frame: track.first_frame,
            last_frame: track.last_frame,
        })
        .collect();
    dhcp_servers.sort_by_key(|a| a.first_frame);
    let rogue_dhcp_suspected = dhcp_servers.len() >= 2;

    let mut icmp_redirects: Vec<IcmpRedirectEntry> = icmp_map.into_values().collect();
    icmp_redirects.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.first_frame.cmp(&b.first_frame))
    });

    let truncated = arp_truncated || dhcp_truncated || icmp_truncated;
    if arp_truncated {
        notes.push(format!(
            "ARP 跟踪 IP 达到上限 {MAX_ARP_IPS}，部分新 IP 已截断。"
        ));
    }
    if dhcp_truncated {
        notes.push(format!(
            "DHCP 服务器条目达到上限 {MAX_DHCP_SERVERS}，部分服务器未纳入。"
        ));
    }
    if icmp_truncated {
        notes.push(format!(
            "ICMP Redirect 条目达到上限 {MAX_ICMP_REDIRECTS}，部分条目已截断。"
        ));
    }
    if read_errors > 0 {
        notes.push(format!("L2–L3 扫描发生 {read_errors} 次读取错误。"));
    }

    LanAnomalyReport {
        arp_anomalies,
        arp_ips_tracked,
        arp_spoof_count,
        dhcp_servers,
        rogue_dhcp_suspected,
        observed_gateway_ips: dhcp_routers.into_iter().map(|ip| ip.to_string()).collect(),
        icmp_redirects,
        truncated,
        arp_truncated,
        dhcp_truncated,
        icmp_truncated,
        read_errors,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReassemblyConfig;
    use crate::reader::index_capture;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempPcap(PathBuf);

    impl TempPcap {
        fn write_frames(tag: &str, frames: &[Vec<u8>]) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "futilewire_lan_test_{tag}_{}_{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let path = dir.join("lan.pcap");
            let mut buf = Vec::new();
            buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
            buf.extend_from_slice(&2u16.to_le_bytes());
            buf.extend_from_slice(&4u16.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&65535u32.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            for (i, f) in frames.iter().enumerate() {
                buf.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&(f.len() as u32).to_le_bytes());
                buf.extend_from_slice(&(f.len() as u32).to_le_bytes());
                buf.extend_from_slice(f);
            }
            std::fs::write(&path, buf).expect("write pcap");
            Self(path)
        }
    }

    impl Drop for TempPcap {
        fn drop(&mut self) {
            if let Some(p) = self.0.parent() {
                let _ = std::fs::remove_dir_all(p);
            }
        }
    }

    fn arp_frame(
        vlan: Option<u16>,
        op: u16,
        smac: [u8; 6],
        sip: [u8; 4],
        tmac: [u8; 6],
        tip: [u8; 4],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&smac);
        if let Some(vid) = vlan {
            f.extend_from_slice(&0x8100u16.to_be_bytes());
            f.extend_from_slice(&vid.to_be_bytes());
        }
        f.extend_from_slice(&0x0806u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.push(6);
        f.push(4);
        f.extend_from_slice(&op.to_be_bytes());
        f.extend_from_slice(&smac);
        f.extend_from_slice(&sip);
        f.extend_from_slice(&tmac);
        f.extend_from_slice(&tip);
        f
    }

    fn dhcp_reply_frame(
        smac: [u8; 6],
        src_ip: [u8; 4],
        msg_type: u8,
        server_id: [u8; 4],
        router: [u8; 4],
        dns: [u8; 4],
    ) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 2; // BOOTREPLY
        bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        // option 53
        bootp.extend_from_slice(&[53, 1, msg_type]);
        // option 54 server id
        bootp.extend_from_slice(&[54, 4]);
        bootp.extend_from_slice(&server_id);
        // option 3 router
        bootp.extend_from_slice(&[3, 4]);
        bootp.extend_from_slice(&router);
        // option 6 dns
        bootp.extend_from_slice(&[6, 4]);
        bootp.extend_from_slice(&dns);
        // end
        bootp.push(255);

        let udp_len = (8 + bootp.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&smac);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[0x45, 0]);
        f.extend_from_slice(&ip_len.to_be_bytes());
        f.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&src_ip);
        f.extend_from_slice(&[255, 255, 255, 255]);
        f.extend_from_slice(&67u16.to_be_bytes());
        f.extend_from_slice(&68u16.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&bootp);
        f
    }

    fn icmp_redirect_frame(
        src: [u8; 4],
        dst: [u8; 4],
        code: u8,
        gw: [u8; 4],
        inner_dst: [u8; 4],
    ) -> Vec<u8> {
        let mut inner_ip = vec![0u8; 20];
        inner_ip[0] = 0x45;
        inner_ip[16..20].copy_from_slice(&inner_dst);

        let mut icmp = Vec::new();
        icmp.push(5);
        icmp.push(code);
        icmp.extend_from_slice(&[0, 0]);
        icmp.extend_from_slice(&gw);
        icmp.extend_from_slice(&inner_ip);

        let ip_len = (20 + icmp.len()) as u16;
        let mut f = Vec::new();
        f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[0x45, 0]);
        f.extend_from_slice(&ip_len.to_be_bytes());
        f.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&icmp);
        f
    }

    #[test]
    fn detects_vlan_arp_spoof_rogue_dhcp_and_icmp_redirect() {
        let frames = vec![
            // VLAN-tagged ARP flip for non-.1 DHCP router IP 10.20.30.100
            arp_frame(
                Some(42),
                2,
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                [10, 20, 30, 100],
                [0, 0, 0, 0, 0, 0],
                [10, 20, 30, 5],
            ),
            arp_frame(
                Some(42),
                2,
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
                [10, 20, 30, 100],
                [0, 0, 0, 0, 0, 0],
                [10, 20, 30, 5],
            ),
            // Two distinct DHCP servers => rogue_dhcp_suspected
            dhcp_reply_frame(
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                [10, 20, 30, 100],
                2,
                [10, 20, 30, 100],
                [10, 20, 30, 100],
                [10, 20, 30, 53],
            ),
            dhcp_reply_frame(
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x66],
                [10, 20, 30, 200],
                5,
                [10, 20, 30, 200],
                [10, 20, 30, 200],
                [10, 20, 30, 200],
            ),
            // ICMP Redirect codes 0 and 1
            icmp_redirect_frame(
                [10, 20, 30, 100],
                [10, 20, 30, 5],
                1,
                [10, 20, 30, 250],
                [93, 184, 216, 34],
            ),
            icmp_redirect_frame(
                [10, 20, 30, 100],
                [10, 20, 30, 5],
                0,
                [10, 20, 30, 251],
                [198, 51, 100, 1],
            ),
        ];

        let pcap = TempPcap::write_frames("all_lan", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_lan_anomalies(&index, None);

        assert_eq!(report.arp_spoof_count, 1);
        assert_eq!(report.arp_anomalies[0].ip, "10.20.30.100");
        assert_eq!(report.arp_anomalies[0].mac_changes, 1);
        assert!(report.arp_anomalies[0].is_gateway_hint);
        assert!(report.arp_anomalies[0].is_spoof_suspected);
        assert_eq!(report.arp_anomalies[0].first_frame, 1);
        assert_eq!(report.arp_anomalies[0].last_frame, 2);

        assert_eq!(report.dhcp_servers.len(), 2);
        assert!(report.rogue_dhcp_suspected);
        assert!(
            report
                .observed_gateway_ips
                .contains(&"10.20.30.100".to_string())
        );

        assert_eq!(report.icmp_redirects.len(), 2);
        assert!(
            report
                .icmp_redirects
                .iter()
                .any(|r| r.code == 1 && r.inner_dst_ip.as_deref() == Some("93.184.216.34"))
        );
    }

    #[test]
    fn malformed_dhcp_options_do_not_loop_or_panic() {
        let mut payload = vec![0u8; 240];
        payload[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        // Zero-length option 53, then overrun option 3 length 200
        payload.extend_from_slice(&[53, 0, 3, 200, 1, 2]);
        let parsed = parse_dhcpv4_options(&payload);
        assert!(parsed.is_some());
        assert!(parsed.unwrap().msg_type.is_none());

        // Truncated VLAN / Ethernet header must return None cleanly
        assert!(strip_ethernet_and_vlans(&[0u8; 10]).is_none());
        assert!(
            strip_ethernet_and_vlans(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x00]).is_none()
        );
    }

    #[test]
    fn ignores_broadcast_multicast_and_zero_arp() {
        let frames = vec![
            arp_frame(
                None,
                1,
                [0, 0, 0, 0, 0, 0],
                [10, 0, 0, 1],
                [0; 6],
                [10, 0, 0, 2],
            ),
            arp_frame(
                None,
                1,
                [0x01, 0, 0, 0, 0, 1], // multicast
                [10, 0, 0, 1],
                [0; 6],
                [10, 0, 0, 2],
            ),
            arp_frame(
                None,
                1,
                [0x02, 0, 0, 0, 0, 1],
                [0, 0, 0, 0], // 0.0.0.0 probe
                [0; 6],
                [10, 0, 0, 2],
            ),
        ];
        let pcap = TempPcap::write_frames("ignore_arp", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_lan_anomalies(&index, None);
        assert_eq!(report.arp_ips_tracked, 0);
        assert_eq!(report.arp_spoof_count, 0);
    }

    #[test]
    fn gratuitous_arp_flood_flags_spoof() {
        let mut frames = Vec::new();
        for _ in 0..GRATUITOUS_ARP_FLOOD_THRESHOLD {
            frames.push(arp_frame(
                None,
                2,
                [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                [192, 168, 1, 1],
                [0xff; 6],
                [192, 168, 1, 1],
            ));
        }
        let pcap = TempPcap::write_frames("garp_flood", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_lan_anomalies(&index, None);
        assert_eq!(report.arp_spoof_count, 1);
        assert_eq!(
            report.arp_anomalies[0].gratuitous_count,
            GRATUITOUS_ARP_FLOOD_THRESHOLD
        );
        assert!(report.arp_anomalies[0].is_gateway_hint);
    }

    #[test]
    fn lan_anomaly_map_caps_set_truncated_flags() {
        let frames = vec![
            arp_frame(
                None,
                2,
                [0x02, 0, 0, 0, 0, 1],
                [10, 0, 0, 10],
                [0xff; 6],
                [10, 0, 0, 1],
            ),
            arp_frame(
                None,
                2,
                [0x02, 0, 0, 0, 0, 2],
                [10, 0, 0, 11],
                [0xff; 6],
                [10, 0, 0, 1],
            ),
            dhcp_reply_frame(
                [0x02, 0, 0, 0, 0, 10],
                [10, 0, 0, 20],
                2,
                [10, 0, 0, 20],
                [10, 0, 0, 1],
                [10, 0, 0, 53],
            ),
            dhcp_reply_frame(
                [0x02, 0, 0, 0, 0, 11],
                [10, 0, 0, 21],
                2,
                [10, 0, 0, 21],
                [10, 0, 0, 1],
                [10, 0, 0, 53],
            ),
            icmp_redirect_frame([10, 0, 0, 1], [10, 0, 0, 2], 1, [10, 0, 0, 3], [8, 8, 8, 8]),
            icmp_redirect_frame([10, 0, 0, 1], [10, 0, 0, 2], 2, [10, 0, 0, 4], [1, 1, 1, 1]),
        ];
        let pcap = TempPcap::write_frames("map_caps", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_lan_anomalies_with_limits(&index, None, 1, 1, 1);
        assert!(report.truncated);
        assert!(report.arp_truncated);
        assert!(report.dhcp_truncated);
        assert!(report.icmp_truncated);
        assert_eq!(report.arp_ips_tracked, 1);
        assert_eq!(report.dhcp_servers.len(), 1);
        assert_eq!(report.icmp_redirects.len(), 1);
    }
}
