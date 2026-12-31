#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_v040_{tag}_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(cli_bin())
        .args(args)
        .output()
        .expect("run futilewire-cli")
}

fn assert_success(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed: status={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn parse_stdout_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout: {e}\nstdout={}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn read_no_bom_utf8(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "unexpected UTF-8 BOM in {}",
        path.display()
    );
    String::from_utf8(bytes).unwrap_or_else(|e| panic!("invalid UTF-8 in {}: {e}", path.display()))
}

// ============================================================================
// Minimal synthetic PCAP / PCAPNG / Ethernet / SocketCAN builders
// ============================================================================

fn build_pcap(link_type: u32, packets: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    data.extend_from_slice(&0i32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&65535u32.to_le_bytes());
    data.extend_from_slice(&link_type.to_le_bytes());
    for (pkt, ts_us) in packets {
        let total = 1_700_000_000_000_000u64 + *ts_us;
        let sec = (total / 1_000_000) as u32;
        let usec = (total % 1_000_000) as u32;
        data.extend_from_slice(&sec.to_le_bytes());
        data.extend_from_slice(&usec.to_le_bytes());
        let len = pkt.len() as u32;
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(pkt);
    }
    data
}

fn build_pcapng_multi(interfaces: &[u32], packets: &[(u32, Vec<u8>, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    // Section Header Block.
    out.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    // Interface Description Blocks.
    for link_type in interfaces {
        let idb_len = 20u32;
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&idb_len.to_le_bytes());
        out.extend_from_slice(&(*link_type as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&idb_len.to_le_bytes());
    }
    // Enhanced Packet Blocks.
    for (iface_id, data, ts_us) in packets {
        let pad = (4 - (data.len() % 4)) % 4;
        let epb_len = (12 + 20 + data.len() + pad) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&epb_len.to_le_bytes());
        out.extend_from_slice(&iface_id.to_le_bytes());
        out.extend_from_slice(&((*ts_us >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&(*ts_us as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&epb_len.to_le_bytes());
    }
    out
}

fn eth_ipv4(proto_num: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(14 + 20 + l4.len());
    p.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    p.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    p.extend_from_slice(&0x0800u16.to_be_bytes());
    let total = 20 + l4.len();
    p.push(0x45);
    p.push(0x00);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&0x0001u16.to_be_bytes());
    p.extend_from_slice(&0x4000u16.to_be_bytes());
    p.push(64);
    p.push(proto_num);
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(l4);
    p
}

fn tcp_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(0x50);
    tcp.push(0x18);
    tcp.extend_from_slice(&0xffffu16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(payload);
    eth_ipv4(6, src, dst, &tcp)
}

fn udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    eth_ipv4(17, src, dst, &udp)
}

fn socketcan_raw(raw_id: u32, dlc: u8, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + data.len());
    v.extend_from_slice(&raw_id.to_be_bytes());
    v.push(dlc);
    v.push(flags);
    v.push(0);
    v.push(0);
    v.extend_from_slice(data);
    v
}

fn can_std(id: u16, data: &[u8]) -> Vec<u8> {
    socketcan_raw(u32::from(id), data.len() as u8, 0, data)
}

fn can_fd(id: u16, data: &[u8]) -> Vec<u8> {
    socketcan_raw(u32::from(id), data.len() as u8, 0x05, data)
}

fn can_ext(id: u32, data: &[u8]) -> Vec<u8> {
    socketcan_raw(0x8000_0000 | id, data.len() as u8, 0, data)
}

fn isotp_sf(pdu: &[u8]) -> Vec<u8> {
    assert!(pdu.len() <= 7);
    let mut d = vec![pdu.len() as u8];
    d.extend_from_slice(pdu);
    d
}

// ============================================================================
// Synthetic ICS/OT payloads
// ============================================================================

fn modbus_write_reg_frame(tid: u16, unit: u8, addr: u16, value: u16) -> Vec<u8> {
    let mut pdu = vec![0x06];
    pdu.extend_from_slice(&addr.to_be_bytes());
    pdu.extend_from_slice(&value.to_be_bytes());
    let len = (1 + pdu.len()) as u16;
    let mut f = Vec::with_capacity(6 + len as usize);
    f.extend_from_slice(&tid.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&len.to_be_bytes());
    f.push(unit);
    f.extend_from_slice(&pdu);
    f
}

fn s7_frame(rosctr: u8, pdu_ref: u16, func: u8) -> Vec<u8> {
    let hdr_len = if matches!(rosctr, 0x01 | 0x07) {
        10
    } else {
        12
    };
    let s7_len = hdr_len + 1;
    let tpkt_len = 4 + 3 + s7_len;
    let mut f = Vec::new();
    f.extend_from_slice(&[0x03, 0x00]);
    f.extend_from_slice(&(tpkt_len as u16).to_be_bytes());
    f.extend_from_slice(&[0x02, 0xF0, 0x80]);
    f.push(0x32);
    f.push(rosctr);
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&pdu_ref.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    if !matches!(rosctr, 0x01 | 0x07) {
        f.extend_from_slice(&[0x00, 0x00]);
    }
    f.push(func);
    f
}

fn iec104_iframe(type_id: u8, ca: u16, ioa: u32) -> Vec<u8> {
    // COT = 6 (Activation) for control commands per IEC 60870-5-104, plus 1-byte command value (SCO/DCO).
    let mut asdu = vec![type_id, 0x01, 0x06, 0x00];
    asdu.extend_from_slice(&ca.to_le_bytes());
    asdu.extend_from_slice(&[
        (ioa & 0xFF) as u8,
        ((ioa >> 8) & 0xFF) as u8,
        ((ioa >> 16) & 0xFF) as u8,
        0x01,
    ]);
    let apdu_len = 4 + asdu.len();
    let mut f = vec![0x68, apdu_len as u8, 0x02, 0x00, 0x02, 0x00];
    f.extend_from_slice(&asdu);
    f
}

fn dnp3_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA6BC;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn dnp3_frame(dst: u16, src: u16, func: u8) -> Vec<u8> {
    let user = [0xC0u8, 0xC0, func, 0x3C, 0x01];
    let mut f = Vec::new();
    f.extend_from_slice(&[0x05, 0x64, (user.len() + 5) as u8, 0xC4]);
    f.extend_from_slice(&dst.to_le_bytes());
    f.extend_from_slice(&src.to_le_bytes());
    let header_crc = dnp3_crc16(&f[..8]);
    f.extend_from_slice(&header_crc.to_le_bytes());
    for chunk in user.chunks(16) {
        f.extend_from_slice(chunk);
        let crc = dnp3_crc16(chunk);
        f.extend_from_slice(&crc.to_le_bytes());
    }
    f
}

fn enip_frame(service: u8) -> Vec<u8> {
    let cip = [service, 0x00, 0x20, 0x01, 0x24, 0x01];
    let mut cpf = Vec::new();
    cpf.extend_from_slice(&2u16.to_le_bytes());
    cpf.extend_from_slice(&0x0000u16.to_le_bytes());
    cpf.extend_from_slice(&0u16.to_le_bytes());
    cpf.extend_from_slice(&0x00B2u16.to_le_bytes());
    cpf.extend_from_slice(&(cip.len() as u16).to_le_bytes());
    cpf.extend_from_slice(&cip);
    let mut f = Vec::new();
    f.extend_from_slice(&0x006Fu16.to_le_bytes());
    f.extend_from_slice(&((cpf.len() + 6) as u16).to_le_bytes());
    f.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&[0u8; 8]);
    f.extend_from_slice(&0u32.to_le_bytes());
    // SendRRData encapsulation body: Interface Handle (4B) + Timeout (2B).
    f.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    f.extend_from_slice(&cpf);
    f
}

fn bacnet_frame(service: u8) -> Vec<u8> {
    let npdu = [0x01u8, 0x04, 0x00, 0x05, 0x01, service];
    let total = 4 + npdu.len();
    let mut f = Vec::new();
    f.push(0x81);
    f.push(0x0A);
    f.extend_from_slice(&(total as u16).to_be_bytes());
    f.extend_from_slice(&npdu);
    f
}

fn opcua_message(kind: &[u8; 3], body: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(kind);
    f.push(b'F');
    f.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    f.extend_from_slice(body);
    f
}

fn opcua_opn(policy: &str) -> Vec<u8> {
    let mut body = 0x0000_0007u32.to_le_bytes().to_vec();
    body.extend_from_slice(&(policy.len() as i32).to_le_bytes());
    body.extend_from_slice(policy.as_bytes());
    opcua_message(b"OPN", &body)
}

fn build_ics_packets() -> Vec<(Vec<u8>, u64)> {
    let src = [10, 10, 1, 5];
    let modbus = tcp_packet(
        src,
        [10, 10, 1, 50],
        40001,
        502,
        1000,
        &modbus_write_reg_frame(1, 1, 10, 0x1234),
    );
    let s7 = tcp_packet(
        src,
        [10, 10, 1, 60],
        40002,
        102,
        1000,
        &s7_frame(0x01, 1, 0x29),
    );
    let iec = tcp_packet(
        src,
        [10, 10, 1, 70],
        40003,
        2404,
        1000,
        &iec104_iframe(45, 1, 100),
    );
    let dnp3 = tcp_packet(
        src,
        [10, 10, 1, 80],
        40004,
        20000,
        1000,
        &dnp3_frame(10, 1, 13),
    );
    let enip = tcp_packet(src, [10, 10, 1, 90], 40005, 44818, 1000, &enip_frame(0x05));
    let bacnet = udp_packet(src, [10, 10, 1, 100], 40006, 47808, &bacnet_frame(20));
    let opcua = tcp_packet(
        src,
        [10, 10, 1, 110],
        40007,
        4840,
        1000,
        &opcua_opn("http://opcfoundation.org/UA/SecurityPolicy#None"),
    );
    vec![
        (modbus, 0),
        (s7, 1_000),
        (iec, 2_000),
        (dnp3, 3_000),
        (enip, 4_000),
        (bacnet, 5_000),
        (opcua, 6_000),
    ]
}

// ============================================================================
// Synthetic IoV / CAN / DBC / DoIP / SOME-IP fixtures
// ============================================================================

const DBC_FIXTURE: &str =
    "BO_ 256 Engine: 8 ECU\n SG_ RPM : 0|16@1+ (0.25,0) [0|16383.75] \"RPM\" ECU\n";

fn build_can_packets() -> Vec<(Vec<u8>, u64)> {
    let mut packets = Vec::new();
    let mut t = 0u64;
    packets.push((can_std(0x100, &[0xE8, 0x03, 0, 0, 0, 0, 0, 0]), t));
    t += 1_000_000;
    packets.push((can_std(0x100, &[0xD0, 0x07, 0, 0, 0, 0, 0, 0]), t));
    t += 500_000;
    packets.push((can_fd(0x200, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]), t));
    t += 500_000;
    // UDS SecurityAccess 0x27 repeated requests (frames 4..=7).
    for _ in 0..4 {
        packets.push((can_std(0x7E0, &isotp_sf(&[0x27, 0x01])), t));
        t += 500_000;
    }
    // Negative responses NRC 0x35 / 0x36 / 0x37 (frames 8..=10).
    for nrc in [0x35u8, 0x36, 0x37] {
        packets.push((can_std(0x7E8, &isotp_sf(&[0x7F, 0x27, nrc])), t));
        t += 500_000;
    }
    // UDS RequestDownload 0x34 (frame 11).
    packets.push((
        can_std(
            0x7E0,
            &isotp_sf(&[0x34, 0x00, 0x44, 0x00, 0x00, 0x10, 0x00]),
        ),
        t,
    ));
    t += 500_000;
    // OBD-II request 0x7DF and speed response 0x7E8 (frames 12..=13).
    packets.push((can_std(0x7DF, &isotp_sf(&[0x01, 0x0D])), t));
    t += 500_000;
    packets.push((can_std(0x7E8, &isotp_sf(&[0x41, 0x0D, 0x64])), t));
    t += 500_000;
    // SAE J1939 PGN 61444 (EEC1) EEC1 engine speed 1000.00 RPM (frame 14).
    packets.push((can_ext(0x0CF0_0400, &[0, 0, 0, 0x40, 0x1F, 0, 0, 0]), t));
    packets
}

fn doip_msg(payload_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + payload.len());
    v.push(0x02);
    v.push(0xFD);
    v.extend_from_slice(&payload_type.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn someip_msg(service_id: u16, method_id: u16, msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + payload.len());
    v.extend_from_slice(&service_id.to_be_bytes());
    v.extend_from_slice(&method_id.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.push(0x01);
    v.push(0x01);
    v.push(msg_type);
    v.push(0x00);
    v.extend_from_slice(payload);
    v
}

fn someip_sd_offer_payload() -> Vec<u8> {
    let mut sd = Vec::new();
    sd.push(0xC0);
    sd.extend_from_slice(&[0, 0, 0]);
    sd.extend_from_slice(&16u32.to_be_bytes());
    // OfferService entry: type=0x01, service=0x1234, instance=0x0001, major=1, TTL=3s.
    sd.extend_from_slice(&[
        0x01, 0, 0, 1, 0x12, 0x34, 0x00, 0x01, 0x01, 0, 0, 3, 0, 0, 0, 0,
    ]);
    // 4-byte big-endian Length of Options Array before options (AUTOSAR PRS_SOMEIPSD).
    sd.extend_from_slice(&12u32.to_be_bytes());
    // IPv4 Endpoint option: 192.168.1.10:30501/UDP (Length excludes Type byte).
    sd.extend_from_slice(&9u16.to_be_bytes());
    sd.push(0x04);
    sd.push(0x00);
    sd.extend_from_slice(&[192, 168, 1, 10]);
    sd.push(0x00);
    sd.push(0x11);
    sd.extend_from_slice(&30501u16.to_be_bytes());
    sd
}

fn build_eth_iov_packets() -> Vec<(Vec<u8>, u64)> {
    let doip = doip_msg(0x8001, &[0x0E, 0x00, 0x0E, 0x01, 0x10, 0x02]);
    let sd_payload = someip_sd_offer_payload();
    let sd_msg = someip_msg(0xFFFF, 0x8100, 0x02, &sd_payload);
    vec![
        (
            tcp_packet([10, 20, 0, 1], [10, 20, 0, 2], 40000, 13400, 1000, &doip),
            0,
        ),
        (
            udp_packet([10, 20, 0, 2], [10, 20, 0, 1], 30490, 40000, &sd_msg),
            1_000,
        ),
    ]
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn cli_ics_json_text_and_safe_out_file() {
    let cap_dir = TempDir::new("ics_cap");
    let out_dir = TempDir::new("ics_out");
    let cap_path = cap_dir.0.join("ics_mix.pcap");
    std::fs::write(&cap_path, build_pcap(1, &build_ics_packets())).expect("write ics pcap");
    let cap = cap_path.to_str().unwrap();

    // JSON report: all 7 protocols, events and high/critical ATT&CK for ICS anomalies.
    let json_out = run_cli(&["ics", cap, "--json"]);
    assert_success(&json_out, "ics --json");
    let report = parse_stdout_json(&json_out);
    let summaries = report["protocol_summaries"]
        .as_array()
        .expect("protocol_summaries array");
    assert_eq!(summaries.len(), 7, "expected all 7 ICS protocols: {report}");
    let detected: Vec<&str> = summaries
        .iter()
        .map(|s| s["protocol"].as_str().expect("protocol string"))
        .collect();
    for proto in [
        "ModbusTcp",
        "S7comm",
        "Iec104",
        "Dnp3",
        "EtherNetIp",
        "BacnetIp",
        "OpcUa",
    ] {
        assert!(
            detected.contains(&proto),
            "missing protocol {proto}: {detected:?}"
        );
        let summary = summaries
            .iter()
            .find(|s| s["protocol"] == proto)
            .expect("summary row");
        assert!(
            summary["event_count"].as_u64().unwrap_or(0) > 0,
            "protocol {proto} has no events"
        );
    }
    let anomalies = report["anomalies"].as_array().expect("anomalies array");
    assert!(!anomalies.is_empty(), "expected ICS anomalies");
    assert!(
        anomalies
            .iter()
            .any(|a| a["severity"] == "Critical" || a["severity"] == "High"),
        "expected high/critical ICS anomalies: {anomalies:?}"
    );
    let techniques: Vec<&str> = anomalies
        .iter()
        .filter_map(|a| a["attack_technique"].as_str())
        .collect();
    for tid in ["T0855", "T0816", "T0842"] {
        assert!(
            techniques.contains(&tid),
            "missing ATT&CK for ICS technique {tid}: {techniques:?}"
        );
    }

    // Text report to a separate directory: valid UTF-8 without BOM and Chinese summary.
    let out_path = out_dir.0.join("ics_report.txt");
    let text_out = run_cli(&["ics", cap, "-o", out_path.to_str().unwrap()]);
    assert_success(&text_out, "ics -o separate dir");
    let text = read_no_bom_utf8(&out_path);
    assert!(
        text.contains("工控/OT 协议分析"),
        "missing Chinese ICS summary"
    );
    assert!(text.contains("高危异常与 ATT&CK for ICS"));
    for label in [
        "Modbus TCP",
        "S7comm",
        "IEC-104",
        "DNP3",
        "EtherNet/IP + CIP",
        "BACnet/IP",
        "OPC UA",
    ] {
        assert!(text.contains(label), "missing protocol label {label}");
    }

    // Output inside the capture directory tree must be safely rejected.
    let inside_out = cap_dir.0.join("must_not_be_created.txt");
    let bad_out = run_cli(&["ics", cap, "-o", inside_out.to_str().unwrap()]);
    assert!(
        !bad_out.status.success(),
        "ics -o inside capture dir unexpectedly succeeded"
    );
    assert!(
        !inside_out.exists(),
        "output file inside capture dir must not be created"
    );
    let entries: Vec<_> = std::fs::read_dir(&cap_dir.0).unwrap().collect();
    assert_eq!(
        entries.len(),
        1,
        "capture dir must contain only the source pcap"
    );
}

#[test]
fn cli_iov_can_dbc_alias_and_safe_out_file() {
    let cap_dir = TempDir::new("iov_cap");
    let out_dir = TempDir::new("iov_out");
    let can_path = cap_dir.0.join("vehicle_can.pcap");
    let dbc_path = cap_dir.0.join("vehicle.dbc");
    std::fs::write(&can_path, build_pcap(227, &build_can_packets())).expect("write CAN pcap");
    std::fs::write(&dbc_path, DBC_FIXTURE).expect("write DBC");
    let can = can_path.to_str().unwrap();
    let dbc = dbc_path.to_str().unwrap();

    // iov --json with DBC waveform + UDS/OBD-II/J1939 events and anomalies.
    let iov_json = run_cli(&["iov", can, "--dbc", dbc, "--json"]);
    assert_success(&iov_json, "iov --dbc --json");
    let report = parse_stdout_json(&iov_json);
    assert_eq!(report["dbc_loaded"], true);
    assert_eq!(report["dbc_message_count"], 1);
    assert_eq!(report["dbc_signal_count"], 1);
    assert_eq!(report["total_can_frames"], 13);
    assert_eq!(report["total_can_fd_frames"], 1);

    let series = report["dbc_series"].as_array().expect("dbc_series array");
    assert!(!series.is_empty(), "expected decoded DBC series");
    let rpm = series
        .iter()
        .find(|s| s["signal_name"] == "RPM")
        .expect("RPM signal series");
    assert_eq!(rpm["message_name"], "Engine");
    assert_eq!(rpm["unit"], "RPM");
    assert_eq!(rpm["sample_count"], 2);
    assert_eq!(rpm["points"].as_array().unwrap().len(), 2);
    assert!((rpm["min_value"].as_f64().unwrap() - 250.0).abs() < 1e-6);
    assert!((rpm["max_value"].as_f64().unwrap() - 500.0).abs() < 1e-6);
    assert!((rpm["last_value"].as_f64().unwrap() - 500.0).abs() < 1e-6);

    let events = report["events"].as_array().expect("events array");
    assert!(events.iter().any(|e| e["protocol"] == "IsoTp"));
    assert!(
        events
            .iter()
            .any(|e| e["protocol"] == "Uds" && e["operation"] == "SecurityAccess RequestSeed")
    );
    assert!(
        events
            .iter()
            .any(|e| e["protocol"] == "Uds" && e["operation"] == "RequestDownload")
    );
    assert!(events.iter().any(|e| {
        e["protocol"] == "ObdIi"
            && e["detail"]
                .as_str()
                .unwrap_or("")
                .contains("车速 = 100 km/h")
    }));
    assert!(events.iter().any(|e| e["protocol"] == "J1939"
        && e["service_or_pgn"] == 61444
        && e["detail"].as_str().unwrap_or("").contains("1000.00 RPM")));

    let anomalies = report["anomalies"].as_array().expect("anomalies array");
    assert!(
        anomalies
            .iter()
            .any(|a| a["rule_id"] == "IOV-UDS-FLASH" && a["attack_technique"] == "T0843"),
        "missing UDS flash anomaly: {anomalies:?}"
    );
    assert!(
        anomalies
            .iter()
            .any(|a| a["rule_id"] == "IOV-UDS-SECACCESS-BRUTE" && a["attack_technique"] == "T0859"),
        "missing UDS SecurityAccess brute-force anomaly: {anomalies:?}"
    );

    // Visible alias `can` writing a text report without BOM.
    let out_path = out_dir.0.join("can_report.txt");
    let alias_out = run_cli(&["can", can, "--dbc", dbc, "-o", out_path.to_str().unwrap()]);
    assert_success(&alias_out, "can alias -o");
    let text = read_no_bom_utf8(&out_path);
    assert!(text.contains("车联网/IoV 分析"));
    assert!(text.contains("DBC 信号波形摘要"));
    assert!(text.contains("Engine::RPM"));
    assert!(text.contains("ATT&CK for ICS"));

    // Ethernet DoIP bridged UDS Programming Session + SOME/IP-SD OfferService.
    let eth_path = cap_dir.0.join("vehicle_eth.pcap");
    std::fs::write(&eth_path, build_pcap(1, &build_eth_iov_packets())).expect("write eth pcap");
    let eth_json = run_cli(&["iov", eth_path.to_str().unwrap(), "--json"]);
    assert_success(&eth_json, "iov eth --json");
    let eth_report = parse_stdout_json(&eth_json);
    let eth_events = eth_report["events"].as_array().expect("events array");
    assert!(eth_events.iter().any(|e| e["protocol"] == "DoIp"
        && e["operation"] == "DiagnosticMessage"
        && e["service_or_pgn"] == 32769));
    assert!(eth_events.iter().any(|e| e["protocol"] == "Uds"
        && e["operation"] == "DiagnosticSessionControl"
        && e["service_or_pgn"] == 16));
    assert!(eth_events.iter().any(|e| {
        e["protocol"] == "SomeIpSd"
            && e["operation"] == "OfferService"
            && e["service_or_pgn"] == 4660
            && e["detail"]
                .as_str()
                .unwrap_or("")
                .contains("192.168.1.10:30501/UDP")
    }));
    let eth_anomalies = eth_report["anomalies"].as_array().expect("anomalies array");
    assert!(
        eth_anomalies
            .iter()
            .any(|a| a["rule_id"] == "IOV-UDS-FLASH" && a["severity"] == "Critical")
    );
}

fn assert_filter_output(out: &Output, label: &str, expected_frames: &[u64]) {
    assert_success(out, label);
    let report = parse_stdout_json(out);
    assert_eq!(
        report["engine"], "rust-core",
        "{label}: must use pure Rust engine"
    );
    assert_eq!(
        report["match_count"].as_u64().unwrap_or(0) as usize,
        expected_frames.len(),
        "{label}: match_count mismatch: {report}"
    );
    let frames: Vec<u64> = report["sample_frames"]
        .as_array()
        .expect("sample_frames array")
        .iter()
        .map(|v| v.as_u64().expect("frame number"))
        .collect();
    assert_eq!(frames, expected_frames, "{label}: frame set mismatch");
}

#[test]
fn cli_filter_and_storyline_with_ics_iov_and_redaction() {
    let cap_dir = TempDir::new("filter_cap");
    let out_dir = TempDir::new("story_out");
    let ics_path = cap_dir.0.join("ics_filter.pcap");
    let can_path = cap_dir.0.join("can_filter.pcap");
    std::fs::write(&ics_path, build_pcap(1, &build_ics_packets())).expect("write ics pcap");
    std::fs::write(&can_path, build_pcap(227, &build_can_packets())).expect("write can pcap");
    let ics = ics_path.to_str().unwrap();
    let can = can_path.to_str().unwrap();

    let f1 = run_cli(&["filter", ics, "modbus && modbus.func == 6", "--json"]);
    assert_filter_output(&f1, "filter modbus.func == 6", &[1]);

    let f2 = run_cli(&["filter", can, "can && can.id == 0x7e0", "--json"]);
    assert_filter_output(&f2, "filter can.id == 0x7e0", &[4, 5, 6, 7, 11]);

    let f3 = run_cli(&["filter", can, "j1939.pgn == 61444", "--json"]);
    assert_filter_output(&f3, "filter j1939.pgn == 61444", &[14]);

    let md_path = out_dir.0.join("ics_storyline.md");
    let sl = run_cli(&[
        "storyline",
        ics,
        "--with-m4",
        "--redact",
        "-o",
        md_path.to_str().unwrap(),
    ]);
    assert_success(&sl, "storyline --with-m4 --redact -o");
    let md = read_no_bom_utf8(&md_path);
    assert!(md.contains("[ICS]"), "expected ICS storyline events");
    assert!(md.contains("ATT&CK for ICS"));
    for tid in ["T0855", "T0816", "T0842"] {
        assert!(md.contains(tid), "missing ATT&CK for ICS id {tid}");
    }
    assert!(
        !md.contains("10.10.1.5"),
        "raw capture IP 10.10.1.5 leaked into redacted storyline"
    );
}

#[test]
fn cli_mcp_query_ics_and_query_iov_end_to_end() {
    let cap_dir = TempDir::new("mcp041_cap");
    let ics_path = cap_dir.0.join("ics_mcp.pcap");
    let iov_path = cap_dir.0.join("iov_mcp.pcapng");
    let dbc_path = cap_dir.0.join("vehicle.dbc");
    std::fs::write(&ics_path, build_pcap(1, &build_ics_packets())).expect("write ics pcap");
    std::fs::write(&dbc_path, DBC_FIXTURE).expect("write DBC");

    // Multi-interface PCAPNG: iface 0 = SocketCAN (CAN/DBC), iface 1 = Ethernet (DoIP/SOME-IP).
    let base_ts = 1_700_000_000_000_000u64;
    let mut ng_packets: Vec<(u32, Vec<u8>, u64)> = Vec::new();
    for (pkt, ts_us) in build_can_packets() {
        ng_packets.push((0, pkt, base_ts + ts_us));
    }
    for (pkt, ts_us) in build_eth_iov_packets() {
        ng_packets.push((1, pkt, base_ts + 4_000_000 + ts_us));
    }
    std::fs::write(&iov_path, build_pcapng_multi(&[227, 1], &ng_packets))
        .expect("write combined pcapng");

    let initial_entries: Vec<_> = std::fs::read_dir(&cap_dir.0).unwrap().collect();
    assert_eq!(initial_entries.len(), 3, "expected 3 fixture files");

    let mut child = Command::new(cli_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn futilewire-cli mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let mut send = |val: Value| {
            writeln!(stdin, "{val}").expect("write jsonrpc");
        };
        send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
        send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
        send(json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"tools/call",
            "params":{
                "name":"query_ics",
                "arguments":{"path":ics_path,"redact":true}
            }
        }));
        send(json!({
            "jsonrpc":"2.0",
            "id":4,
            "method":"tools/call",
            "params":{
                "name":"query_iov",
                "arguments":{"path":iov_path,"dbc_path":dbc_path,"redact":true}
            }
        }));
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().expect("wait mcp");
    assert!(
        output.status.success(),
        "mcp stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 mcp stdout");
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect();
    assert_eq!(lines.len(), 4, "expected 4 responses, got: {stdout}");

    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");

    assert_eq!(lines[1]["id"], 2);
    let tools = lines[1]["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 14, "expected 14 read-only MCP tools");
    for name in ["query_ics", "query_iov"] {
        assert!(
            tools.iter().any(|t| t["name"] == name),
            "missing MCP tool definition {name}"
        );
    }

    // query_ics (redacted)
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);
    let ics_txt = lines[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("query_ics text");
    assert!(
        !ics_txt.contains("10.10.1.5"),
        "query_ics redaction leaked raw IP: {ics_txt}"
    );
    let ics_json: Value = serde_json::from_str(ics_txt).expect("valid query_ics JSON");
    assert_eq!(
        ics_json["protocol_summaries"]
            .as_array()
            .expect("protocol_summaries")
            .len(),
        7
    );
    assert!(
        !ics_json["anomalies"]
            .as_array()
            .expect("anomalies")
            .is_empty()
    );

    // query_iov (redacted + DBC)
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], false);
    let iov_txt = lines[3]["result"]["content"][0]["text"]
        .as_str()
        .expect("query_iov text");
    assert!(
        !iov_txt.contains("10.20.0.1") && !iov_txt.contains("10.20.0.2"),
        "query_iov redaction leaked raw IP: {iov_txt}"
    );
    let iov_json: Value = serde_json::from_str(iov_txt).expect("valid query_iov JSON");
    assert_eq!(iov_json["dbc_loaded"], true);
    assert!(
        !iov_json["dbc_series"]
            .as_array()
            .expect("dbc_series")
            .is_empty()
    );
    let iov_events = iov_json["events"].as_array().expect("events");
    assert!(iov_events.iter().any(|e| e["protocol"] == "J1939"));
    assert!(iov_events.iter().any(|e| e["protocol"] == "ObdIi"));
    assert!(iov_events.iter().any(|e| e["protocol"] == "DoIp"));
    assert!(iov_events.iter().any(|e| e["protocol"] == "SomeIpSd"));
    assert!(
        !iov_json["anomalies"]
            .as_array()
            .expect("anomalies")
            .is_empty()
    );

    // Capture directory must remain completely untouched.
    let entries: Vec<_> = std::fs::read_dir(&cap_dir.0).unwrap().collect();
    assert_eq!(
        entries.len(),
        3,
        "MCP must never write files into capture dir"
    );
}

fn eth_ipv6(mac: [u8; 6], next_header: u8, src: [u8; 16], dst: [u8; 16], l4: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(14 + 40 + l4.len());
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    p.extend_from_slice(&mac);
    p.extend_from_slice(&0x86ddu16.to_be_bytes());
    p.push(0x60);
    p.extend_from_slice(&[0, 0, 0]);
    p.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    p.push(next_header);
    p.push(64);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(l4);
    p
}

fn ipv6_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    udp
}

fn dhcpv6_advertise(duid: &[u8]) -> Vec<u8> {
    let mut payload = vec![2u8, 0, 0, 0];
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&(duid.len() as u16).to_be_bytes());
    payload.extend_from_slice(duid);
    payload
}

fn http_flow(sport: u16, req: &[u8], resp: &[u8]) -> Vec<(Vec<u8>, u64)> {
    vec![
        (
            tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], sport, 80, 1000, req),
            0,
        ),
        (
            tcp_packet([10, 0, 0, 2], [10, 0, 0, 1], 80, sport, 1000, resp),
            1_000,
        ),
    ]
}

#[test]
fn cli_search_decoded_refills_limit_after_dedup_and_sanitizes_output() {
    let cap_dir = TempDir::new("search_decoded");
    let pcap_path = cap_dir.0.join("search.pcap");
    let req = b"GET / HTTP/1.1\r\nHost: ex.test\r\n\r\n";
    let body = "flag{raw_\x1b[31m} then flag%7Bdecoded_one%7D and flag%7Bdecoded_two%7D";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let packets = http_flow(40000, req, resp.as_bytes());
    std::fs::write(&pcap_path, build_pcap(1, &packets)).unwrap();
    let pcap = pcap_path.to_str().unwrap();

    let json_out = run_cli(&["search", pcap, "--decoded", "--limit", "2", "--json"]);
    assert_success(&json_out, "search --decoded --limit 2 --json");
    let hits: Value = parse_stdout_json(&json_out);
    let arr = hits.as_array().expect("search json array");
    assert_eq!(arr.len(), 2, "dedup must still fill limit: {hits}");
    assert!(
        arr.iter().any(|h| h["matched"] == "flag{decoded_one}"),
        "decoded flag missing: {hits}"
    );
    assert!(
        arr.iter()
            .any(|h| h["matched"].as_str().unwrap_or("").starts_with("flag{raw_")),
        "raw default clue missing: {hits}"
    );

    let text_out = run_cli(&["search", pcap, "--decoded", "--limit", "2"]);
    assert_success(&text_out, "search --decoded --limit 2");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        !stdout.contains('\x1b'),
        "raw ANSI escape leaked: {stdout:?}"
    );
    assert!(stdout.contains("命中 2 条线索"), "stdout={stdout}");
}

#[test]
fn cli_web_audit_reports_limit_truncated_and_sanitizes_fields() {
    let cap_dir = TempDir::new("web_audit");
    let pcap_path = cap_dir.0.join("web.pcap");
    let body = b"q=1' UNION SELECT 1,2,3--\x1b[31m";
    let mut req = format!(
        "POST /search?id=1%27%20UNION%20SELECT%201,2,3--\x1b[31m HTTP/1.1\r\nHost: w.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut packets = http_flow(40001, &req, resp);
    let req2 = b"GET /download?file=../../../../etc/passwd HTTP/1.1\r\nHost: w.test\r\n\r\n";
    packets.extend(http_flow(40002, req2, resp));
    std::fs::write(&pcap_path, build_pcap(1, &packets)).unwrap();
    let pcap = pcap_path.to_str().unwrap();

    let json_out = run_cli(&["web-audit", pcap, "--limit", "1", "--json"]);
    assert_success(&json_out, "web-audit --limit 1 --json");
    let report = parse_stdout_json(&json_out);
    assert_eq!(report["limit"], 1);
    assert_eq!(report["truncated"], true);
    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1);
    assert!(
        report["file"].as_str().is_some(),
        "json should include file field: {report}"
    );

    let text_out = run_cli(&["web-audit", pcap, "--limit", "1"]);
    assert_success(&text_out, "web-audit --limit 1");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("limit=1"), "stdout={stdout}");
    assert!(stdout.contains("truncated=true"), "stdout={stdout}");
    assert!(stdout.contains("显示 1 条"), "stdout={stdout}");
    assert!(
        !stdout.contains('\x1b'),
        "raw ANSI escape leaked: {stdout:?}"
    );
}

#[test]
fn cli_lan_limits_and_prints_dhcpv6_and_icmpv6_entries() {
    let cap_dir = TempDir::new("lan_v6");
    let pcap_path = cap_dir.0.join("lan_v6.pcap");
    let client: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let server1: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let server2: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut packets = Vec::new();
    packets.push((
        eth_ipv6(
            [0x02, 0, 0, 0, 0, 1],
            17,
            server1,
            client,
            &ipv6_udp(547, 546, &dhcpv6_advertise(&[0, 1, 0, 1])),
        ),
        0,
    ));
    packets.push((
        eth_ipv6(
            [0x02, 0, 0, 0, 0, 2],
            17,
            server2,
            client,
            &ipv6_udp(547, 546, &dhcpv6_advertise(&[0, 1, 0, 2])),
        ),
        1_000,
    ));
    let mk_redirect = |target_last: u8, dst_last: u8| {
        let mut icmp = vec![137u8, 0, 0, 0, 0, 0, 0, 0];
        let mut target = server1;
        target[15] = target_last;
        let mut redirect_dst = server2;
        redirect_dst[15] = dst_last;
        icmp.extend_from_slice(&target);
        icmp.extend_from_slice(&redirect_dst);
        eth_ipv6([0x02, 0, 0, 0, 0, 3], 58, server1, client, &icmp)
    };
    packets.push((mk_redirect(0x20, 0x30), 2_000));
    packets.push((mk_redirect(0x21, 0x31), 3_000));
    std::fs::write(&pcap_path, build_pcap(1, &packets)).unwrap();
    let pcap = pcap_path.to_str().unwrap();

    let json_out = run_cli(&["lan", pcap, "--limit", "1", "--json"]);
    assert_success(&json_out, "lan --limit 1 --json");
    let parsed = parse_stdout_json(&json_out);
    assert_eq!(parsed["limit"], 1);
    assert_eq!(parsed["truncated"], true);
    let report = &parsed["report"];
    assert_eq!(report["dhcpv6_servers"].as_array().unwrap().len(), 1);
    assert_eq!(report["icmpv6_redirects"].as_array().unwrap().len(), 1);

    let text_out = run_cli(&["lan", pcap, "--limit", "1"]);
    assert_success(&text_out, "lan --limit 1");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("[DHCPv6]"), "stdout={stdout}");
    assert!(stdout.contains("[ICMPv6 Redirect]"), "stdout={stdout}");
    assert!(stdout.contains("DHCPv6服务器=1"), "stdout={stdout}");
    assert!(stdout.contains("ICMPv6重定向=1"), "stdout={stdout}");
}

#[test]
fn cli_wireless_decrypted_out_rejects_existing_target_before_tshark() {
    let cap_dir = TempDir::new("wdec_cap");
    let out_dir = TempDir::new("wdec_out");
    let pcap_path = cap_dir.0.join("wifi.pcap");
    // Minimal valid PCAP header (no packets) is enough for path validation ordering.
    std::fs::write(&pcap_path, build_pcap(1, &[])).unwrap();
    let target = out_dir.0.join("decrypted.pcap");
    std::fs::write(&target, b"keep-me").unwrap();

    let out = run_cli(&[
        "wireless",
        pcap_path.to_str().unwrap(),
        "--mode",
        "wifi",
        "--wpa-pwd",
        "pass",
        "--decrypted-out",
        target.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "existing --decrypted-out target must be rejected"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");
    let entries: Vec<_> = std::fs::read_dir(&out_dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["decrypted.pcap".to_string()]);
}
