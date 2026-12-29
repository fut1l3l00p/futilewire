use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::dbc::{DbcDatabase, parse_dbc_str};
use crate::model::{ReassemblyConfig, linktype};
use crate::reader::index_capture;
use crate::web_audit::Severity;

use super::*;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_pcap_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("futilewire_iov_tests");
    let _ = fs::create_dir_all(&dir);
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{}_{}_{}.pcap", name, std::process::id(), n))
}

fn write_pcap_timed(name: &str, network: u32, packets: &[(Vec<u8>, i64)]) -> PathBuf {
    let mut data = Vec::new();
    data.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    data.extend_from_slice(&0i32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&65535u32.to_le_bytes());
    data.extend_from_slice(&network.to_le_bytes());
    for (pkt, ts_us) in packets {
        let ts = 1_700_000_000i64 * 1_000_000 + *ts_us;
        let sec = (ts / 1_000_000) as u32;
        let usec = (ts % 1_000_000) as u32;
        data.extend_from_slice(&sec.to_le_bytes());
        data.extend_from_slice(&usec.to_le_bytes());
        let len = pkt.len() as u32;
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(pkt);
    }
    let path = temp_pcap_path(name);
    fs::write(&path, data).expect("write pcap");
    path
}

fn analyze_timed(
    name: &str,
    network: u32,
    packets: &[(Vec<u8>, i64)],
    dbc: Option<&DbcDatabase>,
) -> IovReport {
    let path = write_pcap_timed(name, network, packets);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).expect("index capture");
    let report = analyze_iov(&index, dbc).expect("analyze iov");
    let _ = fs::remove_file(&path);
    report
}

fn analyze_eth_packets(name: &str, packets: &[Vec<u8>], dbc: Option<&DbcDatabase>) -> IovReport {
    let timed: Vec<(Vec<u8>, i64)> = packets
        .iter()
        .enumerate()
        .map(|(i, p)| (p.clone(), i as i64 * 1000))
        .collect();
    analyze_timed(name, 1, &timed, dbc)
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
    socketcan_raw(id as u32, data.len() as u8, 0, data)
}

fn can_fd(id: u16, data: &[u8]) -> Vec<u8> {
    socketcan_raw(id as u32, data.len() as u8, 0x05, data)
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

fn isotp_multi(pdu: &[u8]) -> Vec<Vec<u8>> {
    assert!(pdu.len() > 7 && pdu.len() <= 4095);
    let mut out = Vec::new();
    let len = pdu.len();
    let mut ff = vec![0x10 | ((len >> 8) & 0x0F) as u8, (len & 0xFF) as u8];
    ff.extend_from_slice(&pdu[..6]);
    out.push(ff);
    let mut off = 6usize;
    let mut sn = 1u8;
    while off < pdu.len() {
        let end = (off + 7).min(pdu.len());
        let mut cf = vec![0x20 | (sn & 0x0F)];
        cf.extend_from_slice(&pdu[off..end]);
        out.push(cf);
        off += 7;
        sn = if sn == 15 { 0 } else { sn + 1 };
    }
    out
}

fn ipv4_packet(proto_num: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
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
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&0xffffu16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(payload);
    ipv4_packet(6, src, dst, &tcp)
}

fn udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    ipv4_packet(17, src, dst, &udp)
}

fn anomaly<'a>(report: &'a IovReport, rule_id: &str) -> &'a IovAnomaly {
    report
        .anomalies
        .iter()
        .find(|a| a.rule_id == rule_id)
        .unwrap_or_else(|| panic!("missing anomaly {rule_id}: {:?}", report.anomalies))
}

#[test]
fn can_canfd_and_dbc_signal_waveform() {
    let dbc = parse_dbc_str(
        "BO_ 256 Engine: 8 ECU\n SG_ RPM : 0|16@1+ (0.25,0) [0|16383.75] \"RPM\" ECU\n",
    )
    .expect("parse dbc");
    assert_eq!(dbc.message_count, 1);
    let packets = vec![
        (can_std(0x100, &[0xE8, 0x03, 0, 0, 0, 0, 0, 0]), 0),
        (can_std(0x100, &[0xD0, 0x07, 0, 0, 0, 0, 0, 0]), 1_000_000),
        (
            can_fd(0x200, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            1_500_000,
        ),
    ];
    let report = analyze_timed(
        "can_dbc",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        Some(&dbc),
    );
    assert_eq!(report.total_can_frames, 2);
    assert_eq!(report.total_can_fd_frames, 1);
    assert!(report.dbc_loaded);
    assert_eq!(report.dbc_message_count, 1);
    assert_eq!(report.dbc_signal_count, 1);
    assert_eq!(report.dbc_series.len(), 1);
    let series = &report.dbc_series[0];
    assert_eq!(series.can_id, 0x100);
    assert!(!series.is_extended);
    assert_eq!(series.message_name, "Engine");
    assert_eq!(series.signal_name, "RPM");
    assert_eq!(series.unit, "RPM");
    assert_eq!(series.sample_count, 2);
    assert!((series.min_value - 250.0).abs() < 1e-9);
    assert!((series.max_value - 500.0).abs() < 1e-9);
    assert!((series.last_value - 500.0).abs() < 1e-9);
    assert_eq!(series.points.len(), 2);
    assert!((series.points[0].t_sec - 0.0).abs() < 1e-6);
    assert!((series.points[1].t_sec - 1.0).abs() < 1e-6);
    assert_eq!(series.points[0].frame_number, 1);
    assert_eq!(series.points[1].frame_number, 2);

    let id_100 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x100 && !c.is_extended)
        .expect("can id 0x100");
    assert_eq!(id_100.frame_count, 2);
    assert_eq!(id_100.min_dlc, 8);
    assert_eq!(id_100.max_dlc, 8);
    assert_eq!(id_100.dbc_message.as_deref(), Some("Engine"));
    assert_eq!(id_100.first_frame, 1);
    assert_eq!(id_100.last_frame, 2);
    assert!((id_100.median_interval_ms.unwrap() - 1000.0).abs() < 1e-6);
    let id_200 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x200)
        .expect("can id 0x200");
    assert!(id_200.is_fd);
    assert_eq!(id_200.frame_count, 1);
    assert_eq!(id_200.min_dlc, 12);
    assert_eq!(id_200.max_dlc, 12);
    assert!(id_200.median_interval_ms.is_none());
}

#[test]
fn dbc_non_finite_physical_values_are_dropped() {
    let dbc = parse_dbc_str("BO_ 256 Engine: 8 ECU\n SG_ Huge : 0|8@1+ (1e308,0) [0|0] \"\" ECU\n")
        .expect("parse dbc");
    let packets = vec![
        (can_std(0x100, &[1, 0, 0, 0, 0, 0, 0, 0]), 0),
        (can_std(0x100, &[10, 0, 0, 0, 0, 0, 0, 0]), 1_000_000),
    ];
    let report = analyze_timed(
        "can_dbc_nonfinite",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        Some(&dbc),
    );
    assert_eq!(report.dbc_series.len(), 1);
    let series = &report.dbc_series[0];
    assert_eq!(series.sample_count, 1);
    assert_eq!(series.points.len(), 1);
    assert!(series.min_value.is_finite());
    assert!(series.max_value.is_finite());
    assert!(series.last_value.is_finite());
    assert!(
        series
            .points
            .iter()
            .all(|p| p.value.is_finite() && p.t_sec.is_finite())
    );
}

#[test]
fn isotp_multiframe_and_uds_flash_control_anomalies() {
    let mut packets = vec![(can_std(0x7E0, &isotp_sf(&[0x10, 0x02])), 0)];
    let mut t = 1000i64;
    for pdu in [
        vec![0x34, 0x00, 0x44, 0x00, 0x00, 0x10, 0x00],
        vec![0x11, 0x01],
        vec![0x28, 0x01],
        vec![0x2E, 0xF1, 0x90, 0x41, 0x42],
    ] {
        packets.push((can_std(0x7E0, &isotp_sf(&pdu)), t));
        t += 1000;
    }
    let mut transfer_pdu = vec![0x36, 0x01];
    transfer_pdu.extend_from_slice(&[0xAA; 14]);
    for data in isotp_multi(&transfer_pdu) {
        packets.push((can_std(0x7E0, &data), t));
        t += 1000;
    }
    // 29-bit UDS diagnostic addressing (PF=0xDA) must not be treated as J1939.
    packets.push((can_ext(0x18DA_10F1, &isotp_sf(&[0x10, 0x02])), t));
    let report = analyze_timed(
        "isotp_uds",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let flash = anomaly(&report, "IOV-UDS-FLASH");
    assert_eq!(flash.severity, Severity::Critical);
    assert_eq!(flash.attack_technique, "T0843");
    let flash_count = report
        .anomalies
        .iter()
        .filter(|a| a.rule_id == "IOV-UDS-FLASH")
        .count();
    assert_eq!(flash_count, 4);
    let ctrl = anomaly(&report, "IOV-UDS-CTRL");
    assert_eq!(ctrl.severity, Severity::High);
    assert_eq!(ctrl.attack_technique, "T0816");
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "IOV-UDS-CTRL")
            .count(),
        2
    );
    let write = anomaly(&report, "IOV-UDS-WRITE-DID");
    assert_eq!(write.severity, Severity::High);
    assert_eq!(write.attack_technique, "T0836");
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::IsoTp)
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::Uds && e.operation == "TransferData")
    );
    assert!(report.events.iter().any(|e| e.protocol == IovProtocol::Uds
        && e.operation == "DiagnosticSessionControl"
        && e.source.contains("CAN 0x18DA10F1")));
    assert!(
        report
            .protocol_summaries
            .iter()
            .any(|s| s.protocol == IovProtocol::Uds && s.event_count > 0 && s.sensitive_count > 0)
    );
}

#[test]
fn uds_security_access_brute_force() {
    let mut packets = Vec::new();
    let mut t = 0i64;
    for _ in 0..4 {
        packets.push((can_std(0x7E0, &isotp_sf(&[0x27, 0x01])), t));
        t += 500;
    }
    for nrc in [0x35u8, 0x36, 0x37] {
        packets.push((can_std(0x7E8, &isotp_sf(&[0x7F, 0x27, nrc])), t));
        t += 500;
    }
    let report = analyze_timed(
        "uds_brute",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let brute = anomaly(&report, "IOV-UDS-SECACCESS-BRUTE");
    assert_eq!(brute.severity, Severity::High);
    assert_eq!(brute.attack_technique, "T0859");
    assert_eq!(brute.count, 4);
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "IOV-UDS-SECACCESS-BRUTE")
            .count(),
        1
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "SecurityAccess RequestSeed")
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.detail.contains("invalidKey"))
    );
}

#[test]
fn obd_ii_pids_and_vin_reassembly() {
    let mut packets = vec![
        (can_std(0x7DF, &isotp_sf(&[0x01, 0x0D])), 0),
        (can_std(0x7E8, &isotp_sf(&[0x41, 0x0D, 0x64])), 1000),
        (can_std(0x7E8, &isotp_sf(&[0x41, 0x0C, 0x1A, 0xF8])), 2000),
        (can_std(0x7E8, &isotp_sf(&[0x41, 0x05, 0x7B])), 3000),
        (can_std(0x7E8, &isotp_sf(&[0x41, 0x11, 0x80])), 4000),
    ];
    let mut vin_pdu = vec![0x49, 0x02, 0x01];
    vin_pdu.extend_from_slice(b"1HGCM82633A004352");
    let mut t = 5000i64;
    for data in isotp_multi(&vin_pdu) {
        packets.push((can_std(0x7E8, &data), t));
        t += 1000;
    }
    let report = analyze_timed("obd", u32::from(linktype::CAN_SOCKETCAN), &packets, None);
    let details: Vec<&str> = report
        .events
        .iter()
        .filter(|e| e.protocol == IovProtocol::ObdIi)
        .map(|e| e.detail.as_str())
        .collect();
    assert!(details.iter().any(|d| d.contains("车速 = 100 km/h")));
    assert!(details.iter().any(|d| d.contains("发动机转速 = 1726 RPM")));
    assert!(details.iter().any(|d| d.contains("冷却液温度 = 83 ℃")));
    assert!(details.iter().any(|d| d.contains("节气门开度 = 50.2 %")));
    assert!(
        details
            .iter()
            .any(|d| d.contains("VIN = 1HGCM82633A004352"))
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "OBD-II Mode 01 请求")
    );
    assert!(report.anomalies.is_empty());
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

#[test]
fn doip_bridged_uds_and_reject_burst() {
    let mut rejects = Vec::new();
    for code in [0x00u8, 0x02, 0x03] {
        let payload = [0x0E, 0x00, 0x0E, 0x80, code, 0, 0, 0, 0];
        rejects.extend_from_slice(&doip_msg(0x0006, &payload));
    }
    let server_to_client = tcp_packet(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        13400,
        40000,
        1000,
        0x18,
        &rejects,
    );
    let mut diag_stream = Vec::new();
    diag_stream.extend_from_slice(&doip_msg(0x8001, &[0x0E, 0x00, 0x0E, 0x01, 0x10, 0x02]));
    diag_stream.extend_from_slice(&doip_msg(
        0x8001,
        &[
            0x0E, 0x00, 0x0E, 0x01, 0x34, 0x00, 0x44, 0x00, 0x00, 0x10, 0x00,
        ],
    ));
    let client_to_server = tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        40000,
        13400,
        2000,
        0x18,
        &diag_stream,
    );
    let report = analyze_eth_packets("doip", &[server_to_client, client_to_server], None);
    let reject = anomaly(&report, "IOV-DOIP-REJECT-BURST");
    assert_eq!(reject.severity, Severity::Medium);
    assert_eq!(reject.attack_technique, "T0855");
    assert_eq!(reject.count, 3);
    assert!(reject.detail.contains("3"));
    let flash_count = report
        .anomalies
        .iter()
        .filter(|a| a.rule_id == "IOV-UDS-FLASH" && a.severity == Severity::Critical)
        .count();
    assert_eq!(flash_count, 2);
    assert!(report.events.iter().any(|e| e.protocol == IovProtocol::DoIp
        && e.operation == "DiagnosticMessage"
        && e.service_or_pgn == Some(0x8001)));
    assert!(report.events.iter().any(|e| e.protocol == IovProtocol::Uds
        && e.operation == "DiagnosticSessionControl"
        && e.source.contains("10.0.0.1:40000")));
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::Uds && e.operation == "RequestDownload")
    );
    assert!(
        report
            .protocol_summaries
            .iter()
            .any(|s| s.protocol == IovProtocol::DoIp)
    );
    assert!(
        report
            .protocol_summaries
            .iter()
            .any(|s| s.protocol == IovProtocol::Uds)
    );
}

#[test]
fn tcp_reassembly_out_of_order_doip_segments() {
    let diag = doip_msg(0x8001, &[0x0E, 0x00, 0x0E, 0x01, 0x10, 0x02]);
    let split = 5;
    let part1 = diag[..split].to_vec();
    let part2 = diag[split..].to_vec();
    let src = [10, 0, 0, 1];
    let dst = [10, 0, 0, 2];
    let seq = 3000u32;
    let p_later = tcp_packet(
        src,
        dst,
        40000,
        13400,
        seq + part1.len() as u32,
        0x18,
        &part2,
    );
    let p_earlier = tcp_packet(src, dst, 40000, 13400, seq, 0x18, &part1);
    let report = analyze_eth_packets("doip_ooo", &[p_later, p_earlier], None);
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::DoIp && e.operation == "DiagnosticMessage"),
        "expected DoIP event after out-of-order reassembly: {:?}",
        report.events
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::Uds && e.operation == "DiagnosticSessionControl")
    );
}

#[test]
fn someip_sd_and_heuristic_someip() {
    let flags = 0xC0u8;
    let entries_len = 32u32;
    let mut sd = Vec::new();
    sd.push(flags);
    sd.extend_from_slice(&[0, 0, 0]);
    sd.extend_from_slice(&entries_len.to_be_bytes());
    sd.extend_from_slice(&[
        0x01, 0, 0, 1, 0x12, 0x34, 0x00, 0x01, 0x01, 0, 0, 3, 0, 0, 0, 0,
    ]);
    sd.extend_from_slice(&[
        0x00, 0, 0, 0, 0x56, 0x78, 0x00, 0x02, 0x01, 0, 0, 10, 0, 0, 0, 0,
    ]);
    sd.extend_from_slice(&12u32.to_be_bytes());
    sd.extend_from_slice(&9u16.to_be_bytes());
    sd.push(0x04);
    sd.push(0x00);
    sd.extend_from_slice(&[192, 168, 1, 10]);
    sd.push(0x00);
    sd.push(0x11);
    sd.extend_from_slice(&30501u16.to_be_bytes());
    let sd_msg = someip_msg(0xFFFF, 0x8100, 0x02, &sd);
    let p1 = udp_packet([10, 0, 0, 2], [10, 0, 0, 1], 30490, 40000, &sd_msg);
    let normal = someip_msg(0x1234, 0x0001, 0x00, &[0xDE, 0xAD]);
    let p2 = udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 30490, &normal);
    let heuristic = someip_msg(0x2233, 0x0004, 0x02, &[1, 2, 3, 4]);
    let p3 = udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40001, 30501, &heuristic);
    let report = analyze_eth_packets("someip", &[p1, p2, p3], None);
    let sd_events: Vec<&IovEvent> = report
        .events
        .iter()
        .filter(|e| e.protocol == IovProtocol::SomeIpSd)
        .collect();
    assert!(sd_events.iter().any(|e| e.operation == "OfferService"
        && e.service_or_pgn == Some(0x1234)
        && e.detail.contains("TTL=3s")
        && e.detail.contains("192.168.1.10:30501/UDP")));
    assert!(sd_events.iter().any(|e| e.operation == "FindService"
        && e.service_or_pgn == Some(0x5678)
        && e.detail.contains("TTL=10s")
        && e.detail.contains("192.168.1.10:30501/UDP")));
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::SomeIp
                && e.operation == "Request"
                && e.service_or_pgn == Some(0x1234))
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::SomeIp
                && e.operation == "Notification"
                && e.service_or_pgn == Some(0x2233))
    );
}

#[test]
fn j1939_pgn_and_bam_rts_reassembly() {
    let mut packets = Vec::new();
    let mut t = 0i64;
    let eec1_id = 0x0CF0_0400u32;
    packets.push((can_ext(eec1_id, &[0, 0, 0, 0x40, 0x1F, 0, 0, 0]), t));
    t += 1000;

    let vin = b"1HGCM82633A004352";
    let cm_bam_id = 0x18EC_FF00u32;
    let cm_bam = [0x20u8, 0x11, 0x00, 0x03, 0xFF, 0xEC, 0xFE, 0x00];
    packets.push((can_ext(cm_bam_id, &cm_bam), t));
    t += 1000;
    let dt_id = 0x18EB_FF00u32;
    for i in 0..3usize {
        let seq = (i + 1) as u8;
        let start = i * 7;
        let end = ((i + 1) * 7).min(vin.len());
        let mut data = vec![seq];
        data.extend_from_slice(&vin[start..end]);
        while data.len() < 8 {
            data.push(0xFF);
        }
        packets.push((can_ext(dt_id, &data), t));
        t += 1000;
    }

    let cm_rts_id = 0x18EC_0110u32;
    let cm_rts = [0x10u8, 0x08, 0x00, 0x02, 0xFF, 0x00, 0xEE, 0x00];
    packets.push((can_ext(cm_rts_id, &cm_rts), t));
    t += 1000;
    let dt_rts_id = 0x18EB_0110u32;
    let name_bytes = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let mut d1 = vec![1u8];
    d1.extend_from_slice(&name_bytes[..7]);
    let mut d2 = vec![2u8, name_bytes[7]];
    while d2.len() < 8 {
        d2.push(0xFF);
    }
    packets.push((can_ext(dt_rts_id, &d1), t));
    t += 1000;
    packets.push((can_ext(dt_rts_id, &d2), t));

    let report = analyze_timed("j1939", u32::from(linktype::CAN_SOCKETCAN), &packets, None);
    assert_eq!(report.total_can_frames, packets.len() as u64);
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::J1939
                && e.service_or_pgn == Some(61444)
                && e.detail.contains("1000.00 RPM"))
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::J1939
                && e.operation == "TP.CM BAM"
                && e.service_or_pgn == Some(60416))
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::J1939
                && e.service_or_pgn == Some(65260)
                && e.detail.contains("VIN=1HGCM82633A004352"))
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::J1939 && e.operation == "TP.CM RTS")
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::J1939
                && e.service_or_pgn == Some(60928)
                && e.detail.contains("NAME=0x0807060504030201"))
    );
    assert!(report.events.iter().any(|e| e.operation == "TP.DT"));
    assert!(report.anomalies.is_empty());
}

#[test]
fn can_flood_and_periodic_injection_detection() {
    let mut packets = Vec::new();
    for i in 0..50u64 {
        let data = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        packets.push((can_std(0x300, &data), i as i64 * 500));
    }
    let injection_times = [
        0i64, 20_000, 40_000, 60_000, 80_000, 100_000, 100_500, 120_000, 120_500, 140_000, 140_500,
        160_000,
    ];
    let base = 1_000_000i64;
    for (i, off) in injection_times.iter().enumerate() {
        let data = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        packets.push((can_std(0x400, &data), base + *off));
    }
    let report = analyze_timed(
        "can_anomaly",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let flood = anomaly(&report, "IOV-CAN-FLOOD");
    assert_eq!(flood.severity, Severity::High);
    assert_eq!(flood.attack_technique, "T0814");
    assert_eq!(flood.protocol, IovProtocol::Can);
    assert_eq!(flood.count, 50);
    let injection = anomaly(&report, "IOV-CAN-INJECTION");
    assert_eq!(injection.severity, Severity::High);
    assert_eq!(injection.attack_technique, "T0855");
    assert_eq!(injection.count, 3);
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "IOV-CAN-INJECTION")
            .count(),
        1
    );
    let id_300 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x300)
        .expect("id 0x300");
    assert_eq!(id_300.frame_count, 50);
    assert!((id_300.median_interval_ms.unwrap() - 0.5).abs() < 1e-9);
    assert!((id_300.min_interval_ms.unwrap() - 0.5).abs() < 1e-9);
    assert!((id_300.max_interval_ms.unwrap() - 0.5).abs() < 1e-9);
    let id_400 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x400)
        .expect("id 0x400");
    assert_eq!(id_400.frame_count, 12);
    assert!(id_400.median_interval_ms.unwrap() >= 10.0);
}

#[test]
fn probe_iov_packet_covers_all_protocols() {
    let can_uds = can_std(0x7E0, &isotp_sf(&[0x10, 0x02]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &can_uds, None, None, None, &[])
        .expect("can uds probe");
    assert!(m.is_can);
    assert_eq!(m.can_id, Some(0x7E0));
    assert!(!m.can_extended);
    assert!(!m.can_fd);
    assert_eq!(m.uds_sid, Some(0x10));
    assert!(!m.is_obd);
    assert_eq!(m.j1939_pgn, None);

    let can_obd = can_std(0x7DF, &isotp_sf(&[0x02, 0x01, 0x0D]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &can_obd, None, None, None, &[])
        .expect("can obd probe");
    assert!(m.is_can);
    assert!(m.is_obd);
    assert_eq!(m.can_id, Some(0x7DF));
    assert_eq!(m.uds_sid, None);

    let can_fd_frame = can_fd(0x123, &[0u8; 12]);
    let m = probe_iov_packet(
        linktype::CAN_SOCKETCAN,
        &can_fd_frame,
        None,
        None,
        None,
        &[],
    )
    .expect("can fd probe");
    assert!(m.is_can);
    assert!(m.can_fd);
    assert_eq!(m.can_id, Some(0x123));

    let can_j = can_ext(0x0CF0_0400, &[0u8; 8]);
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &can_j, None, None, None, &[])
        .expect("j1939 probe");
    assert!(m.is_can);
    assert!(m.can_extended);
    assert_eq!(m.j1939_pgn, Some(61444));

    let mut sll = vec![0u8; 16];
    sll[14] = 0x00;
    sll[15] = 0x0C;
    sll.extend_from_slice(&can_uds);
    let m =
        probe_iov_packet(linktype::LINUX_SLL, &sll, None, None, None, &[]).expect("sll can probe");
    assert!(m.is_can);
    assert_eq!(m.can_id, Some(0x7E0));

    let doip = doip_msg(0x8001, &[0x0E, 0x00, 0x0E, 0x01, 0x10, 0x02]);
    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Tcp),
        Some(40000),
        Some(13400),
        &doip,
    )
    .expect("doip probe");
    assert!(!m.is_can);
    assert_eq!(m.doip_type, Some(0x8001));
    assert_eq!(m.someip_service, None);

    let someip = someip_msg(0x1234, 0x0001, 0x00, &[1, 2, 3]);
    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Udp),
        Some(40000),
        Some(30490),
        &someip,
    )
    .expect("someip probe");
    assert_eq!(m.someip_service, Some(0x1234));

    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Udp),
        Some(40000),
        Some(30501),
        &someip,
    )
    .expect("someip heuristic probe");
    assert_eq!(m.someip_service, Some(0x1234));

    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Tcp),
        Some(40000),
        Some(80),
        &someip,
    );
    assert!(m.is_none());

    assert!(
        probe_iov_packet(
            1,
            &[],
            Some(TransportProto::Udp),
            Some(40000),
            Some(40001),
            b"hello world",
        )
        .is_none()
    );
}

#[test]
fn tcp_stream_collection_enforces_byte_and_segment_caps() {
    let src = [10, 21, 0, 1];
    let dst = [10, 21, 0, 2];
    let mut big_packets = Vec::new();
    let big_payload = vec![0x00u8; 60_000];
    for i in 0..9u32 {
        big_packets.push((
            tcp_packet(
                src,
                dst,
                56000,
                13400,
                1000 + i * 60_000,
                0x18,
                &big_payload,
            ),
            i as i64 * 1_000_000,
        ));
    }
    let report = analyze_timed("iov_byte_cap_eth", 1, &big_packets, None);
    assert!(report.scan_truncated);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("分段超过单方向上限"))
    );

    let mut many_packets = Vec::new();
    for i in 0..=MAX_REASM_SEGMENTS_PER_DIR as u32 {
        many_packets.push((
            tcp_packet(
                [10, 21, 1, 1],
                [10, 21, 1, 2],
                56001,
                13400,
                5000 + i,
                0x18,
                &[0x00],
            ),
            i as i64 * 1000,
        ));
    }
    let report = analyze_timed("iov_seg_cap_eth", 1, &many_packets, None);
    assert!(report.scan_truncated);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("分段超过单方向上限"))
    );
}

#[test]
fn reassemble_direction_extreme_sequence_numbers_do_not_panic_or_drop_valid_data() {
    let make = |seq: u32, arrival_idx: usize, payload: &[u8]| Segment {
        seq,
        arrival_idx,
        frame_number: arrival_idx as u32 + 1,
        ts_rel_us: 0,
        payload: payload.to_vec(),
    };
    let (buf, truncated) = reassemble_direction(vec![
        make(0, 0, b"ABCD"),
        make(0x8000_0000, 1, b"XXXX"),
        make(4, 2, b"EFGH"),
    ]);
    assert_eq!(buf, b"ABCDEFGH");
    assert!(truncated);

    let (buf, truncated) =
        reassemble_direction(vec![make(0x8000_0000, 0, b"XXXX"), make(0, 1, b"ABCD")]);
    assert_eq!(buf, b"XXXX");
    assert!(truncated);
}

#[test]
fn probe_iov_packet_uds_positive_responses_and_diag_scope() {
    let resp = can_std(0x7E8, &isotp_sf(&[0x50, 0x02]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &resp, None, None, None, &[])
        .expect("positive response probe");
    assert_eq!(m.uds_sid, Some(0x50));

    let sec_resp = can_std(0x7E8, &isotp_sf(&[0x67, 0x01, 0xAA]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &sec_resp, None, None, None, &[])
        .expect("security response probe");
    assert_eq!(m.uds_sid, Some(0x67));

    let normal = can_std(0x123, &isotp_sf(&[0x50, 0x02]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &normal, None, None, None, &[])
        .expect("normal can probe");
    assert_eq!(m.uds_sid, None);

    let j1939 = can_ext(0x0CF0_0400, &isotp_sf(&[0x50, 0x02]));
    let m = probe_iov_packet(linktype::CAN_SOCKETCAN, &j1939, None, None, None, &[])
        .expect("j1939 probe");
    assert_eq!(m.uds_sid, None);
    assert_eq!(m.j1939_pgn, Some(61444));

    let doip = doip_msg(0x8001, &[0x0E, 0x00, 0x0E, 0x01, 0x50, 0x02]);
    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Tcp),
        Some(40000),
        Some(13400),
        &doip,
    )
    .expect("doip positive response probe");
    assert_eq!(m.doip_type, Some(0x8001));
    assert_eq!(m.uds_sid, Some(0x50));

    let ack = doip_msg(0x8002, &[0x0E, 0x00, 0x0E, 0x01, 0x50]);
    let m = probe_iov_packet(
        1,
        &[],
        Some(TransportProto::Tcp),
        Some(40000),
        Some(13400),
        &ack,
    )
    .expect("doip ack probe");
    assert_eq!(m.doip_type, Some(0x8002));
    assert_eq!(m.uds_sid, None);
}

#[test]
fn can_interval_stats_and_anomalies_use_sorted_timestamps() {
    let mut packets = Vec::new();
    for i in 0..50u64 {
        let ts = (49 - i) as i64 * 500;
        packets.push((can_std(0x300, &[i as u8, 0, 0, 0, 0, 0, 0, 0]), ts));
    }
    let injection_times = [
        0i64, 20_000, 40_000, 60_000, 80_000, 100_000, 120_000, 140_000, 160_000, 100_500, 120_500,
        140_500,
    ];
    let base = 1_000_000i64;
    for (i, off) in injection_times.iter().enumerate() {
        packets.push((can_std(0x400, &[i as u8, 0, 0, 0, 0, 0, 0, 0]), base + *off));
    }
    let report = analyze_timed(
        "can_unsorted_timestamps",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let flood = anomaly(&report, "IOV-CAN-FLOOD");
    assert_eq!(flood.count, 50);
    let id_300 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x300)
        .expect("id 0x300");
    assert!(id_300.min_interval_ms.unwrap() >= 0.0);
    assert!(id_300.median_interval_ms.unwrap() >= 0.0);
    assert!((id_300.min_interval_ms.unwrap() - 0.5).abs() < 1e-9);
    assert!((id_300.median_interval_ms.unwrap() - 0.5).abs() < 1e-9);

    let injection = anomaly(&report, "IOV-CAN-INJECTION");
    assert_eq!(injection.count, 3);
    let id_400 = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x400)
        .expect("id 0x400");
    assert!(id_400.min_interval_ms.unwrap() >= 0.0);
    assert!(id_400.median_interval_ms.unwrap() >= 10.0);
}

#[test]
fn someip_heuristic_rejects_nonzero_return_code_requests() {
    let mut bad = someip_msg(0x2233, 0x0004, 0x02, &[1, 2, 3, 4]);
    bad[15] = 0x01;
    let p_bad = udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40001, 30501, &bad);
    let report = analyze_eth_packets("someip_bad_rc", &[p_bad], None);
    assert!(report.events.is_empty());
}

#[test]
fn uds_suppress_bit_flash_and_extended_sensitive_services() {
    let packets = vec![
        (can_std(0x7E0, &isotp_sf(&[0x10, 0x82])), 0),
        (
            can_std(
                0x7E0,
                &isotp_sf(&[0x3D, 0x00, 0x10, 0x00, 0x00, 0xAA, 0xBB]),
            ),
            1000,
        ),
        (
            can_std(0x7E0, &isotp_sf(&[0x2F, 0xF1, 0x90, 0x03, 0x00])),
            2000,
        ),
        (
            can_std(
                0x7E0,
                &isotp_sf(&[0x38, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00]),
            ),
            3000,
        ),
        (can_std(0x7E0, &isotp_sf(&[0x27, 0x81])), 4000),
    ];
    let report = analyze_timed(
        "uds_extended",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let flash = anomaly(&report, "IOV-UDS-FLASH");
    assert_eq!(flash.severity, Severity::Critical);
    assert_eq!(flash.attack_technique, "T0843");
    assert!(report.events.iter().any(|e| e.protocol == IovProtocol::Uds
        && e.operation == "DiagnosticSessionControl"
        && e.detail.contains("0x82")
        && e.is_sensitive));
    let write_mem = anomaly(&report, "IOV-UDS-WRITE-MEMORY");
    assert_eq!(write_mem.severity, Severity::High);
    assert_eq!(write_mem.attack_technique, "T0836");
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "WriteMemoryByAddress" && e.is_sensitive)
    );
    let io_ctrl = anomaly(&report, "IOV-UDS-IO-CONTROL");
    assert_eq!(io_ctrl.severity, Severity::High);
    assert_eq!(io_ctrl.attack_technique, "T0855");
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "InputOutputControlByIdentifier" && e.is_sensitive)
    );
    let file_xfer = anomaly(&report, "IOV-UDS-FILE-TRANSFER");
    assert_eq!(file_xfer.severity, Severity::High);
    assert_eq!(file_xfer.attack_technique, "T0843");
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "RequestFileTransfer" && e.is_sensitive)
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "SecurityAccess RequestSeed")
    );
}

#[test]
fn uds_security_access_high_frequency_without_nrc_wording() {
    let mut packets = Vec::new();
    for i in 0..6u16 {
        packets.push((can_std(0x7E0, &isotp_sf(&[0x27, 0x01])), i as i64 * 1000));
    }
    let report = analyze_timed(
        "uds_brute_no_nrc",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let brute = anomaly(&report, "IOV-UDS-SECACCESS-BRUTE");
    assert_eq!(brute.count, 6);
    assert!(
        brute.detail.contains("未观测到否定响应"),
        "{}",
        brute.detail
    );
    assert!(!brute.detail.contains("3 次"), "{}", brute.detail);
}

#[test]
fn obd_no_pid_modes_and_dtc_responses() {
    let packets = vec![
        (can_std(0x7DF, &isotp_sf(&[0x04])), 0),
        (can_std(0x7E8, &isotp_sf(&[0x44])), 1000),
        (
            can_std(0x7E8, &isotp_sf(&[0x43, 0x02, 0x01, 0x33, 0x04, 0x20])),
            2000,
        ),
        (can_std(0x7E8, &isotp_sf(&[0x47, 0x01, 0x01, 0x33])), 3000),
        (can_std(0x7E8, &isotp_sf(&[0x4A, 0x01, 0x04, 0x20])), 4000),
    ];
    let report = analyze_timed(
        "obd_no_pid",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let obd: Vec<&IovEvent> = report
        .events
        .iter()
        .filter(|e| e.protocol == IovProtocol::ObdIi)
        .collect();
    assert!(obd.iter().any(|e| e.operation == "OBD-II Mode 04 请求"));
    assert!(
        obd.iter()
            .any(|e| e.detail.contains("清除故障码确认") && e.operation.contains("Mode 04"))
    );
    assert!(obd.iter().any(|e| e.detail.contains("DTC 数量 2")
        && e.detail.contains("P0133")
        && e.detail.contains("P0420")));
    assert!(
        obd.iter()
            .any(|e| e.operation.contains("Mode 07") && e.detail.contains("P0133"))
    );
    assert!(
        obd.iter()
            .any(|e| e.operation.contains("Mode 0A") && e.detail.contains("P0420"))
    );
    assert!(report.anomalies.is_empty());
}

#[test]
fn can_zero_timestamps_do_not_false_flood() {
    let mut packets = Vec::new();
    for i in 0..60u64 {
        let data = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        packets.push((can_std(0x300, &data), 0));
    }
    let report = analyze_timed(
        "can_zero_ts",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    assert!(
        report.anomalies.is_empty(),
        "unexpected anomalies: {:?}",
        report.anomalies
    );
    let id = report
        .can_ids
        .iter()
        .find(|c| c.can_id == 0x300)
        .expect("id 0x300");
    assert_eq!(id.frame_count, 60);
    assert!(id.median_interval_ms.is_none());
}

#[test]
fn can_flood_detected_after_512_slow_frames() {
    let mut packets = Vec::new();
    for i in 0..512u64 {
        let data = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        packets.push((can_std(0x300, &data), (i * 10_000) as i64));
    }
    let base = 6_000_000i64;
    for i in 0..50u64 {
        let data = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        packets.push((can_std(0x300, &data), base + (i * 500) as i64));
    }
    let report = analyze_timed(
        "can_flood_after_slow",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    let flood = anomaly(&report, "IOV-CAN-FLOOD");
    assert_eq!(flood.severity, Severity::High);
    assert_eq!(flood.attack_technique, "T0814");
    assert_eq!(flood.count, 562);
}

#[test]
fn can_rtr_frame_not_decoded_into_dbc_waveform() {
    let dbc =
        parse_dbc_str("BO_ 256 Engine: 8 ECU\n SG_ RPM : 0|16@1+ (0.25,0) [0|16383] \"RPM\" ECU\n")
            .expect("parse dbc");
    let normal = can_std(0x100, &[0xE8, 0x03, 0, 0, 0, 0, 0, 0]);
    let rtr = socketcan_raw(0x4000_0000 | 0x100, 8, 0, &[0xFF; 8]);
    let report = analyze_timed(
        "can_rtr_dbc",
        u32::from(linktype::CAN_SOCKETCAN),
        &[(normal, 0), (rtr, 1_000_000)],
        Some(&dbc),
    );
    assert_eq!(report.dbc_series.len(), 1);
    let series = &report.dbc_series[0];
    assert_eq!(series.sample_count, 1);
    assert_eq!(series.points.len(), 1);
    assert!((series.last_value - 250.0).abs() < 1e-9);
    assert_eq!(report.events.len(), 0);
}

#[test]
fn j1939_rejects_inconsistent_total_packets() {
    let vin = b"1HGCM82633A004352";
    let mut packets = Vec::new();
    let mut t = 0i64;
    let cm_bam_id = 0x18EC_FF00u32;
    // total_len = 17 requires ceil(17/7) = 3 packets, but declares 2.
    let cm_bam = [0x20u8, 0x11, 0x00, 0x02, 0xFF, 0xEC, 0xFE, 0x00];
    packets.push((can_ext(cm_bam_id, &cm_bam), t));
    t += 1000;
    let dt_id = 0x18EB_FF00u32;
    for i in 0..3usize {
        let seq = (i + 1) as u8;
        let start = i * 7;
        let end = ((i + 1) * 7).min(vin.len());
        let mut data = vec![seq];
        data.extend_from_slice(&vin[start..end]);
        while data.len() < 8 {
            data.push(0xFF);
        }
        packets.push((can_ext(dt_id, &data), t));
        t += 1000;
    }
    let report = analyze_timed(
        "j1939_bad_packets",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.operation == "TP.CM BAM" && e.detail.contains("参数不一致"))
    );
    assert!(
        !report
            .events
            .iter()
            .any(|e| e.service_or_pgn == Some(65260) && e.detail.contains("VIN=")),
        "malformed TP.CM must not reassemble: {:?}",
        report.events
    );
}

#[test]
fn isotp_strict_lengths_and_non_diag_complete_event_kept() {
    let malformed_sf = can_std(0x7E0, &[0x05, 0x10, 0x02]);
    let malformed_ff = can_std(0x7E0, &[0x10, 0x03, 0x10, 0x02, 0, 0, 0, 0]);
    let report = analyze_timed(
        "isotp_malformed",
        u32::from(linktype::CAN_SOCKETCAN),
        &[(malformed_sf, 0), (malformed_ff, 1000)],
        None,
    );
    assert!(
        !report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::Uds || e.operation == "ISO-TP PDU 重组完成"),
        "malformed ISO-TP must be rejected: {:?}",
        report.events
    );

    let non_diag_pdu = [0x99u8, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33];
    let mut packets = Vec::new();
    let mut t = 0i64;
    for data in isotp_multi(&non_diag_pdu) {
        packets.push((can_std(0x123, &data), t));
        t += 1000;
    }
    let report = analyze_timed(
        "isotp_non_diag",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::IsoTp && e.operation == "ISO-TP PDU 重组完成")
    );
    assert!(!report.events.iter().any(|e| e.protocol == IovProtocol::Uds));
}

#[test]
fn doip_nack_uses_nack_table_and_requires_min_length() {
    let short_nack = doip_msg(0x8003, &[0x0E, 0x00, 0x0E, 0x01]);
    let valid_nack = doip_msg(0x8003, &[0x0E, 0x00, 0x0E, 0x01, 0x06]);
    let mut stream = Vec::new();
    stream.extend_from_slice(&short_nack);
    stream.extend_from_slice(&valid_nack);
    let pkt = tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        40000,
        13400,
        1000,
        0x18,
        &stream,
    );
    let report = analyze_eth_packets("doip_nack", &[pkt], None);
    let nacks: Vec<&IovEvent> = report
        .events
        .iter()
        .filter(|e| e.protocol == IovProtocol::DoIp && e.operation == "DiagnosticMessageNack")
        .collect();
    assert_eq!(nacks.len(), 1);
    assert!(
        nacks[0].detail.contains("Target unreachable"),
        "{}",
        nacks[0].detail
    );
}

#[test]
fn someip_sd_rejects_unaligned_or_oob_entries_len() {
    let entries_len = 17u32;
    let mut sd = Vec::new();
    sd.push(0xC0);
    sd.extend_from_slice(&[0, 0, 0]);
    sd.extend_from_slice(&entries_len.to_be_bytes());
    sd.extend_from_slice(&[0u8; 17]);
    sd.extend_from_slice(&0u32.to_be_bytes());
    let sd_msg = someip_msg(0xFFFF, 0x8100, 0x02, &sd);
    let pkt = udp_packet([10, 0, 0, 2], [10, 0, 0, 1], 30490, 40000, &sd_msg);
    let report = analyze_eth_packets("someip_sd_bad_len", &[pkt], None);
    assert!(
        !report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::SomeIpSd)
    );
}

#[test]
fn cancel_returns_partial_report_with_note() {
    let path = write_pcap_timed(
        "cancel",
        u32::from(linktype::CAN_SOCKETCAN),
        &[(can_std(0x123, &[1, 2, 3, 4]), 0)],
    );
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).expect("index capture");
    let cancel = AtomicBool::new(true);
    let report = analyze_iov_cancellable(&index, None, Some(&cancel)).expect("analyze iov");
    let _ = fs::remove_file(&path);
    assert_eq!(report.total_events, 0);
    assert!(report.notes.iter().any(|n| n.contains("取消")));
}

#[test]
fn j1939_tp_dt_does_not_emit_truncated_data_at_last_declared_packet() {
    let mut packets = Vec::new();
    let mut t = 0i64;
    let cm_bam = [0x20u8, 0x11, 0x00, 0x03, 0xFF, 0xEC, 0xFE, 0x00];
    packets.push((can_ext(0x18EC_FF00, &cm_bam), t));
    t += 1000;
    let dt_id = 0x18EB_FF00u32;
    // seq 1 + 7 bytes, seq 2 + 7 bytes, seq 3 + only 2 bytes (total 16 < 17).
    packets.push((
        can_ext(dt_id, &[1, b'1', b'H', b'G', b'C', b'M', b'8', b'2']),
        t,
    ));
    t += 1000;
    packets.push((
        can_ext(dt_id, &[2, b'6', b'3', b'3', b'A', b'0', b'0', b'4']),
        t,
    ));
    t += 1000;
    packets.push((can_ext(dt_id, &[3, b'3', b'5']), t));
    t += 1000;
    packets.push((can_ext(dt_id, &[4, b'6', b'2']), t));
    let report = analyze_timed(
        "j1939_truncated_tp",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    assert!(
        !report
            .events
            .iter()
            .any(|e| e.service_or_pgn == Some(65260)),
        "truncated TP.DT must not be emitted early: {:?}",
        report.events
    );
    let tp_dt_last = report
        .events
        .iter()
        .rfind(|e| e.operation == "TP.DT")
        .expect("TP.DT events");
    assert!(
        tp_dt_last.detail.contains("丢弃会话"),
        "seq > total_packets must drop session: {}",
        tp_dt_last.detail
    );
}

#[test]
fn non_automotive_heuristic_does_not_preconsume_global_scan_quota() {
    let unrelated = vec![0xAAu8; 2000];
    let p1 = udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 40001, &unrelated);
    let someip = someip_msg(0x2233, 0x0004, 0x02, &[1, 2, 3, 4]);
    let p2 = udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40002, 30501, &someip);
    let path = write_pcap_timed("iov_heuristic_quota", 1, &[(p1, 0), (p2, 1000)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    let file = index.open_verified_capture_file().unwrap();
    let mut analyzer = Analyzer::new(file, None, None);
    analyzer.total_scan_bytes = MAX_IOV_TOTAL_SCAN_BYTES - 1000;
    analyzer.scan_packets(&index);
    let report = analyzer.finish();
    let _ = fs::remove_file(&path);
    assert!(
        report
            .events
            .iter()
            .any(|e| e.protocol == IovProtocol::SomeIp && e.service_or_pgn == Some(0x2233)),
        "valid heuristic SOME/IP must still be scanned: {:?}",
        report.events
    );
    assert!(!report.scan_truncated);
}

#[test]
fn can_short_interval_uses_sorted_timestamps_only() {
    let mut packets = Vec::new();
    for i in 0..50u64 {
        packets.push((
            can_std(0x555, &[i as u8, 0, 0, 0, 0, 0, 0, 0]),
            (i as i64) * 100_000,
        ));
    }
    let base = 6_000_000i64;
    for i in 0..60i64 {
        packets.push((
            can_std(0x555, &[i as u8, 0, 0, 0, 0, 0, 0, 0]),
            base + (i % 2) * 500,
        ));
    }
    let report = analyze_timed(
        "can_sorted_short_burst",
        u32::from(linktype::CAN_SOCKETCAN),
        &packets,
        None,
    );
    assert!(
        !report
            .anomalies
            .iter()
            .any(|a| a.rule_id == "IOV-CAN-FLOOD"),
        "out-of-order alternating timestamps must not fake a short burst: {:?}",
        report.anomalies
    );
}

#[test]
fn probe_iov_packet_requires_explicit_transport_and_port() {
    let someip = someip_msg(0x1234, 0x0001, 0x00, &[1, 2, 3]);
    assert!(probe_iov_packet(1, &[], None, Some(30490), Some(30490), &someip).is_none());
    assert!(probe_iov_packet(1, &[], Some(TransportProto::Udp), None, None, &someip).is_none());
    assert!(
        probe_iov_packet(
            1,
            &[],
            Some(TransportProto::Icmp),
            Some(30490),
            Some(30490),
            &someip
        )
        .is_none()
    );
    assert!(
        probe_iov_packet(
            1,
            &[],
            Some(TransportProto::Udp),
            Some(30490),
            None,
            &someip
        )
        .is_some()
    );
}
