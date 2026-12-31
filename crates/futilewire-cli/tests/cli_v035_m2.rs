#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use futilewire_core::{ReassemblyConfig, index_capture, linktype};
use serde_json::Value;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_futilewire-cli"))
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fw_cli_m2_{name}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_pcap(path: &Path, link_type: u32, frames: &[(u32, u32, Vec<u8>)]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&link_type.to_le_bytes());
    for (ts_sec, ts_usec, data) in frames {
        buf.extend_from_slice(&ts_sec.to_le_bytes());
        buf.extend_from_slice(&ts_usec.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    }
    fs::write(path, buf).unwrap();
}

fn write_pcapng_with_dsb(path: &Path, link_type: u16, ts_us: u64, payload: &[u8]) {
    let mut buf = Vec::new();
    // SHB
    buf.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
    buf.extend_from_slice(&28u32.to_le_bytes());
    buf.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(-1i64).to_le_bytes());
    buf.extend_from_slice(&28u32.to_le_bytes());
    // IDB (if_tsresol = 6)
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&32u32.to_le_bytes());
    buf.extend_from_slice(&link_type.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&9u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&[6u8, 0, 0, 0]);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&32u32.to_le_bytes());
    // DSB (type 10, TLSK)
    let secret = b"CLIENT_RANDOM aa bb\n";
    let pad = (4 - (secret.len() % 4)) % 4;
    let dsb_total = (12 + 8 + secret.len() + pad) as u32;
    buf.extend_from_slice(&10u32.to_le_bytes());
    buf.extend_from_slice(&dsb_total.to_le_bytes());
    buf.extend_from_slice(&futilewire_core::PCAPNG_DSB_TYPE_TLSK.to_le_bytes());
    buf.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    buf.extend_from_slice(secret);
    buf.extend_from_slice(&vec![0u8; pad]);
    buf.extend_from_slice(&dsb_total.to_le_bytes());
    // EPB
    let epb_pad = (4 - (payload.len() % 4)) % 4;
    let epb_total = (12 + 20 + payload.len() + epb_pad) as u32;
    buf.extend_from_slice(&6u32.to_le_bytes());
    buf.extend_from_slice(&epb_total.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
    buf.extend_from_slice(&(ts_us as u32).to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&vec![0u8; epb_pad]);
    buf.extend_from_slice(&epb_total.to_le_bytes());
    fs::write(path, buf).unwrap();
}

fn eth_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let ip_len = (20 + 20 + payload.len()) as u16;
    let mut pkt = vec![0u8; 14 + 20 + 20];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[22] = 64;
    pkt[23] = 6;
    pkt[26..30].copy_from_slice(&src.octets());
    pkt[30..34].copy_from_slice(&dst.octets());
    pkt[34..36].copy_from_slice(&sport.to_be_bytes());
    pkt[36..38].copy_from_slice(&dport.to_be_bytes());
    pkt[46] = 0x50;
    pkt[47] = 0x18;
    pkt.extend_from_slice(payload);
    pkt
}

fn raw_ip_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut pkt = vec![0u8; 20 + 8];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn cli_diff_pcap_json_and_text() {
    let dir = temp_dir("diff");
    let base_p = dir.join("base.pcap");
    let tgt_p = dir.join("target.pcap");

    write_pcap(
        &base_p,
        1,
        &[(
            100,
            0,
            eth_ipv4_tcp(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                40001,
                80,
                b"GET /health HTTP/1.1\r\nHost: alpha.example\r\n\r\n",
            ),
        )],
    );
    write_pcap(
        &tgt_p,
        1,
        &[
            (
                200,
                0,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 0, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 2),
                    40001,
                    80,
                    b"GET /health HTTP/1.1\r\nHost: alpha.example\r\n\r\n",
                ),
            ),
            (
                202,
                0,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 0, 0, 42),
                    Ipv4Addr::new(10, 0, 0, 88),
                    50002,
                    8443,
                    b"GET /items?id=1'+UNION+SELECT+1,2 HTTP/1.1\r\nHost: beta.example\r\n\r\n",
                ),
            ),
        ],
    );

    let out = Command::new(cli_bin())
        .args(["diff-pcap"])
        .arg(&base_p)
        .arg(&tgt_p)
        .args(["--limit", "20", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["delta"]["packets_delta"].as_i64(), Some(1));
    assert!(
        val["endpoints"]["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["ip"] == "10.0.0.42")
    );
    assert!(
        val["domains"]["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["value"] == "beta.example")
    );
    assert!(
        val["ports"]["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["port"] == 8443)
    );

    let text_out = Command::new(cli_bin())
        .args(["diff-pcap"])
        .arg(&base_p)
        .arg(&tgt_p)
        .output()
        .unwrap();
    assert!(text_out.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_merge_pcap_offsets_dsb_strip_and_safety_checks() {
    let dir = temp_dir("merge");
    let in_a = dir.join("in_a");
    let in_b = dir.join("in_b");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_a).unwrap();
    fs::create_dir_all(&in_b).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let p1 = in_a.join("part1.pcap");
    let p2 = in_b.join("part2.pcapng");
    write_pcap(
        &p1,
        1,
        &[
            (
                100,
                0,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 1, 0, 1),
                    Ipv4Addr::new(10, 1, 0, 2),
                    40000,
                    80,
                    b"GET /1 HTTP/1.1\r\nHost: one.example\r\n\r\n",
                ),
            ),
            (
                105,
                0,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 1, 0, 1),
                    Ipv4Addr::new(10, 1, 0, 2),
                    40000,
                    80,
                    b"GET /3 HTTP/1.1\r\nHost: three.example\r\n\r\n",
                ),
            ),
        ],
    );
    write_pcapng_with_dsb(
        &p2,
        linktype::RAW_IP,
        104_000_000,
        &raw_ip_udp(
            Ipv4Addr::new(10, 2, 0, 1),
            Ipv4Addr::new(10, 2, 0, 2),
            55555,
            9999,
            b"hello",
        ),
    );

    let merged = out_dir.join("merged.pcapng");
    let out = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p1)
        .arg(&p2)
        .arg("-o")
        .arg(&merged)
        .args(["--offset", "2=-2000", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["total_packets_written"].as_u64(), Some(3));
    assert_eq!(val["total_dsb_stripped"].as_u64(), Some(1));
    assert_eq!(val["interface_count"].as_u64(), Some(2));

    let idx = index_capture(&merged, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(idx.packets.len(), 3);
    assert_eq!(idx.stats.pcapng_dsb_count, 0);
    assert_eq!(idx.packets[0].link_type, 1);
    assert_eq!(idx.packets[1].link_type, linktype::RAW_IP);
    assert_eq!(idx.packets[2].link_type, 1);
    assert!(idx.packets[0].ts_rel_us <= idx.packets[1].ts_rel_us);
    assert!(idx.packets[1].ts_rel_us <= idx.packets[2].ts_rel_us);

    // Refuse overwrite
    let overwrite = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p1)
        .arg(&p2)
        .arg("-o")
        .arg(&merged)
        .output()
        .unwrap();
    assert!(!overwrite.status.success());

    // Refuse writing inside input capture directory
    let inside = in_a.join("inside.pcapng");
    let bad_dir = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p1)
        .arg(&p2)
        .arg("-o")
        .arg(&inside)
        .output()
        .unwrap();
    assert!(!bad_dir.status.success());

    // Reject duplicate --offset
    let bad_out = out_dir.join("dup.pcapng");
    let dup = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p1)
        .arg(&p2)
        .arg("-o")
        .arg(&bad_out)
        .args(["--offset", "2=10", "--offset", "2=20"])
        .output()
        .unwrap();
    assert!(!dup.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_merge_pcap_nanosecond_spb_btsnoop_and_deferred_mkdir() {
    let dir = temp_dir("merge_round1");
    let in_a = dir.join("in_a");
    let in_b = dir.join("in_b");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_a).unwrap();
    fs::create_dir_all(&in_b).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    // Nanosecond PCAP (0xa1b23c4d)
    let p_nano = in_a.join("nano.pcap");
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xa1b2_3c4du32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        let data = eth_ipv4_tcp(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            40000,
            80,
            b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        );
        buf.extend_from_slice(&100u32.to_le_bytes());
        buf.extend_from_slice(&500_000_000u32.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&data);
        fs::write(&p_nano, buf).unwrap();
    }

    // PCAPNG with SPB (untimestamped) + EPB
    let p_spb = in_b.join("with_spb.pcapng");
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        // IDB
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&9u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&[6u8, 0, 0, 0]);
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());
        // SPB (type 3)
        let spb_pkt = vec![0x11u8; 20];
        let spb_total = (12 + 4 + spb_pkt.len()) as u32;
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&spb_total.to_le_bytes());
        buf.extend_from_slice(&(spb_pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&spb_pkt);
        buf.extend_from_slice(&spb_total.to_le_bytes());
        // EPB
        let epb_pkt = raw_ip_udp(
            Ipv4Addr::new(10, 1, 0, 1),
            Ipv4Addr::new(10, 1, 0, 2),
            5000,
            53,
            b"hi",
        );
        let pad = (4 - (epb_pkt.len() % 4)) % 4;
        let epb_total = (12 + 20 + epb_pkt.len() + pad) as u32;
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(&epb_total.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        let ts_us = 101_000_000u64;
        buf.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        buf.extend_from_slice(&(ts_us as u32).to_le_bytes());
        buf.extend_from_slice(&(epb_pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(epb_pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&epb_pkt);
        buf.extend_from_slice(&vec![0u8; pad]);
        buf.extend_from_slice(&epb_total.to_le_bytes());
        fs::write(&p_spb, buf).unwrap();
    }

    let merged = out_dir.join("nano_spb.pcapng");
    let out = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p_nano)
        .arg(&p_spb)
        .arg("-o")
        .arg(&merged)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["total_packets_written"].as_u64(), Some(2));
    assert_eq!(val["total_skipped_untimestamped_spb"].as_u64(), Some(1));
    let notes = val["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("SPB"))
    );
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("微秒精度"))
    );

    // Failed input must NOT leave a newly created output directory behind.
    let p_bad = in_b.join("missing.pcap");
    let uncreated = out_dir.join("never_created");
    let bad = Command::new(cli_bin())
        .arg("merge-pcap")
        .arg(&p_nano)
        .arg(&p_bad)
        .arg("-o")
        .arg(uncreated.join("out.pcapng"))
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(!uncreated.exists());

    let _ = fs::remove_dir_all(&dir);
}
