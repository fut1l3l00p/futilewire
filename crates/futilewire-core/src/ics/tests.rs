use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::model::ReassemblyConfig;
use crate::reader::index_capture;
use crate::web_audit::Severity;

use super::*;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_pcap_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("futilewire_ics_tests");
    let _ = fs::create_dir_all(&dir);
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{}_{}_{}.pcap", name, std::process::id(), n))
}

fn write_pcap(name: &str, packets: &[Vec<u8>]) -> PathBuf {
    let mut data = Vec::new();
    data.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    data.extend_from_slice(&0i32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&65535u32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    for (i, pkt) in packets.iter().enumerate() {
        let ts = 1_700_000_000u32 + i as u32;
        data.extend_from_slice(&ts.to_le_bytes());
        data.extend_from_slice(&(i as u32 * 1000).to_le_bytes());
        data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        data.extend_from_slice(pkt);
    }
    let path = temp_pcap_path(name);
    fs::write(&path, data).expect("write pcap");
    path
}

fn analyze_packets(name: &str, packets: &[Vec<u8>]) -> IcsReport {
    let path = write_pcap(name, packets);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).expect("index");
    let report = analyze_ics(&index).expect("analyze");
    let _ = fs::remove_file(&path);
    report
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

fn modbus_frame(tid: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let len = (1 + pdu.len()) as u16;
    let mut f = Vec::with_capacity(6 + len as usize);
    f.extend_from_slice(&tid.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&len.to_be_bytes());
    f.push(unit);
    f.extend_from_slice(pdu);
    f
}

fn modbus_read_frame(tid: u16, unit: u8, addr: u16) -> Vec<u8> {
    let mut pdu = vec![0x03];
    pdu.extend_from_slice(&addr.to_be_bytes());
    pdu.extend_from_slice(&1u16.to_be_bytes());
    modbus_frame(tid, unit, &pdu)
}

fn modbus_write_reg_frame(tid: u16, unit: u8, addr: u16, value: u16) -> Vec<u8> {
    let mut pdu = vec![0x06];
    pdu.extend_from_slice(&addr.to_be_bytes());
    pdu.extend_from_slice(&value.to_be_bytes());
    modbus_frame(tid, unit, &pdu)
}

fn s7_frame(rosctr: u8, pdu_ref: u16, func: u8) -> Vec<u8> {
    s7_frame_with_param(rosctr, pdu_ref, &[func], &[])
}

fn s7_frame_with_param(rosctr: u8, pdu_ref: u16, param: &[u8], data: &[u8]) -> Vec<u8> {
    let hdr_len = if matches!(rosctr, 0x01 | 0x07) {
        10
    } else {
        12
    };
    let s7_len = hdr_len + param.len() + data.len();
    let tpkt_len = 4 + 3 + s7_len;
    let mut f = Vec::new();
    f.extend_from_slice(&[0x03, 0x00]);
    f.extend_from_slice(&(tpkt_len as u16).to_be_bytes());
    f.extend_from_slice(&[0x02, 0xF0, 0x80]);
    f.push(0x32);
    f.push(rosctr);
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&pdu_ref.to_be_bytes());
    f.extend_from_slice(&(param.len() as u16).to_be_bytes());
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    if !matches!(rosctr, 0x01 | 0x07) {
        f.extend_from_slice(&[0x00, 0x00]);
    }
    f.extend_from_slice(param);
    f.extend_from_slice(data);
    f
}

fn enip_implicit_io_frame(seq: u32) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&0x8002u16.to_le_bytes());
    f.extend_from_slice(&8u16.to_le_bytes());
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    f.extend_from_slice(&0x00B1u16.to_le_bytes());
    f.extend_from_slice(&4u16.to_le_bytes());
    f.extend_from_slice(&0x0001u16.to_le_bytes());
    f.extend_from_slice(&[0xAA, 0xBB]);
    f
}

fn dnp3_frame_payload(func: u8, extra: &[u8]) -> Vec<u8> {
    let mut user = vec![0xC0u8, 0xC0, func];
    user.extend_from_slice(extra);
    let mut f = Vec::new();
    f.extend_from_slice(&[0x05, 0x64, (user.len() + 5) as u8, 0xC4]);
    f.extend_from_slice(&10u16.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes());
    let header_crc = dnp3_crc16(&f[..8]);
    f.extend_from_slice(&header_crc.to_le_bytes());
    for chunk in user.chunks(16) {
        f.extend_from_slice(chunk);
        let crc = dnp3_crc16(chunk);
        f.extend_from_slice(&crc.to_le_bytes());
    }
    f
}

fn iec104_iframe(type_id: u8, ca: u16, ioa: u32) -> Vec<u8> {
    iec104_iframe_cot(type_id, ca, ioa, 0x06)
}

fn iec104_info_value_len(type_id: u8) -> usize {
    match type_id {
        45 | 46 | 47 | 100 | 101 | 105 => 1,
        102 => 0,
        48 | 49 => 3,
        50 | 51 => 5,
        103 => 7,
        104 => 2,
        107 => 9,
        58..=60 => 8,
        61 | 62 => 10,
        63 | 64 => 12,
        _ => 1,
    }
}

fn iec104_iframe_cot(type_id: u8, ca: u16, ioa: u32, cot: u8) -> Vec<u8> {
    let mut asdu = vec![type_id, 0x01, cot, 0x00];
    asdu.extend_from_slice(&ca.to_le_bytes());
    asdu.extend_from_slice(&[
        (ioa & 0xFF) as u8,
        ((ioa >> 8) & 0xFF) as u8,
        ((ioa >> 16) & 0xFF) as u8,
    ]);
    asdu.resize(asdu.len() + iec104_info_value_len(type_id), 0);
    let apdu_len = 4 + asdu.len();
    let mut f = vec![0x68, apdu_len as u8, 0x02, 0x00, 0x02, 0x00];
    f.extend_from_slice(&asdu);
    f
}

fn iec104_mei_frame(cot: u8, ca: u16, coi: u8) -> Vec<u8> {
    // IEC 60870-5-104 M_EI_NA_1 (type 70): 6-byte ASDU header + 3-byte IOA (0) + 1-byte COI.
    let mut asdu = vec![70u8, 0x01, cot, 0x00];
    asdu.extend_from_slice(&ca.to_le_bytes());
    asdu.extend_from_slice(&[0x00, 0x00, 0x00, coi]);
    let apdu_len = 4 + asdu.len();
    let mut f = vec![0x68, apdu_len as u8, 0x02, 0x00, 0x02, 0x00];
    f.extend_from_slice(&asdu);
    f
}

fn iec104_uframe(code: u8) -> Vec<u8> {
    vec![0x68, 0x04, code, 0x00, 0x00, 0x00]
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

fn has_anomaly(report: &IcsReport, rule_id: &str) -> bool {
    report.anomalies.iter().any(|a| a.rule_id == rule_id)
}

// ---------------------------------------------------------------------------
// Modbus TCP
// ---------------------------------------------------------------------------

#[test]
fn modbus_read_write_broadcast_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&modbus_read_frame(1, 1, 0));
    payload.extend_from_slice(&modbus_write_reg_frame(2, 1, 10, 0x1234));
    payload.extend_from_slice(&modbus_write_reg_frame(3, 0, 20, 0x1));
    let pkt = tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        40000,
        502,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("modbus_rw", &[pkt]);
    assert_eq!(report.total_events, 3);
    assert_eq!(report.events[0].protocol, IcsProtocol::ModbusTcp);
    assert_eq!(report.events[0].function_code, Some(3));
    assert!(!report.events[0].is_control_or_write);
    assert_eq!(report.events[1].function_code, Some(6));
    assert!(report.events[1].is_control_or_write);
    assert!(has_anomaly(&report, "ICS-MODBUS-WRITE"));
    assert!(has_anomaly(&report, "ICS-MODBUS-BROADCAST-WRITE"));
    let broadcast = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-MODBUS-BROADCAST-WRITE")
        .expect("broadcast anomaly");
    assert_eq!(broadcast.severity, Severity::Critical);
    assert_eq!(broadcast.attack_technique, "T0855");
    let normal_write = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-MODBUS-WRITE")
        .expect("write anomaly");
    assert_eq!(normal_write.severity, Severity::High);
    assert_eq!(normal_write.attack_technique, "T0836");
    assert!(
        report
            .protocol_summaries
            .iter()
            .any(|s| s.protocol == IcsProtocol::ModbusTcp
                && s.event_count == 3
                && s.write_or_control_count == 2)
    );
    assert!(
        report
            .devices
            .iter()
            .any(|d| d.ip == "10.0.0.2" && d.role == "ICS 服务端" && d.ports.contains(&502))
    );
}

#[test]
fn modbus_exception_burst_anomaly() {
    let mut payload = Vec::new();
    for tid in 1..=5u16 {
        payload.extend_from_slice(&modbus_frame(tid, 1, &[0x83, 0x02]));
    }
    let pkt = tcp_packet(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        502,
        40000,
        5000,
        0x18,
        &payload,
    );
    let report = analyze_packets("modbus_exc", &[pkt]);
    assert_eq!(report.total_events, 5);
    let anomaly = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-MODBUS-EXC-BURST")
        .expect("exception burst anomaly");
    assert_eq!(anomaly.severity, Severity::Medium);
    assert_eq!(anomaly.attack_technique, "T0846");
    assert_eq!(anomaly.count, 5);
}

#[test]
fn modbus_address_scan_anomaly() {
    let mut payload = Vec::new();
    for addr in 0..16u16 {
        payload.extend_from_slice(&modbus_read_frame(addr + 1, 1, addr));
    }
    let pkt = tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        41000,
        502,
        100,
        0x18,
        &payload,
    );
    let report = analyze_packets("modbus_scan", &[pkt]);
    assert_eq!(report.total_events, 16);
    let anomaly = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-MODBUS-ADDR-SCAN")
        .expect("scan anomaly");
    assert_eq!(anomaly.severity, Severity::Medium);
    assert_eq!(anomaly.attack_technique, "T0840");
    assert_eq!(anomaly.count, 16);
}

#[test]
fn modbus_sticky_frames_and_truncated_tail_tolerated() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&modbus_read_frame(1, 1, 1));
    payload.extend_from_slice(&modbus_write_reg_frame(2, 1, 2, 3));
    let partial = modbus_read_frame(3, 1, 4);
    payload.extend_from_slice(&partial[..partial.len() - 2]);
    let pkt = tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        42000,
        502,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("modbus_trunc", &[pkt]);
    assert_eq!(report.total_events, 2);
}

#[test]
fn modbus_fc23_uses_write_start_address_and_rejects_len_two() {
    let pdu = [
        0x17, 0x00, 0x01, 0x00, 0x02, 0x12, 0x34, 0x00, 0x01, 0x02, 0x00, 0x0A,
    ];
    let frame = modbus_frame(10, 3, &pdu);
    let parsed = super::parsers::parse_modbus_tcp_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::ModbusTcp);
    assert_eq!(parsed[0].function_code, Some(0x17));
    assert!(parsed[0].is_control_or_write);
    assert_eq!(parsed[0].addr_u16, Some(3));
    assert!(
        parsed[0].detail.contains("start_addr=4660"),
        "detail={}",
        parsed[0].detail
    );
    assert!(
        parsed[0]
            .unit_or_addr
            .as_deref()
            .is_some_and(|s| s.contains("addr=4660"))
    );
    assert!(parsed[0].anomaly.is_some());

    // MBAP length == 2 leaves only a 1-byte PDU and must be rejected.
    let short = modbus_frame(11, 3, &[0x17]);
    assert!(super::parsers::parse_modbus_tcp_stream(&short).is_empty());
    assert!(probe_ics_packet(TransportProto::Tcp, 40000, 502, &short).is_none());
}

#[test]
fn modbus_responses_are_not_writes_or_address_scans() {
    // Request write FC 0x06 (to port 502) and its response (from port 502).
    let req = tcp_packet(
        [10, 20, 0, 1],
        [10, 20, 0, 2],
        40000,
        502,
        1000,
        0x18,
        &modbus_write_reg_frame(1, 1, 5, 7),
    );
    let resp_pdu = [0x06u8, 0x00, 0x05, 0x00, 0x07];
    let resp = tcp_packet(
        [10, 20, 0, 2],
        [10, 20, 0, 1],
        502,
        40000,
        2000,
        0x18,
        &modbus_frame(1, 1, &resp_pdu),
    );
    let report = analyze_packets("modbus_write_resp", &[req, resp]);
    assert_eq!(report.total_events, 2);
    let response_event = report
        .events
        .iter()
        .find(|e| e.src_port == 502)
        .expect("response event");
    assert!(!response_event.is_control_or_write);
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-MODBUS-WRITE")
            .count(),
        1
    );
    assert_eq!(report.total_anomalies, 1);

    // 16 read responses whose byte_count/data bytes look like distinct
    // addresses must not be counted as an address scan.
    let mut payload = Vec::new();
    for i in 0..16u16 {
        let pdu = [0x03u8, 0x02, (i >> 8) as u8, i as u8];
        payload.extend_from_slice(&modbus_frame(i + 1, 1, &pdu));
    }
    let pkt = tcp_packet(
        [10, 20, 0, 2],
        [10, 20, 0, 1],
        502,
        40001,
        3000,
        0x18,
        &payload,
    );
    let report = analyze_packets("modbus_read_resp_scan", &[pkt]);
    assert_eq!(report.total_events, 16);
    assert!(!has_anomaly(&report, "ICS-MODBUS-ADDR-SCAN"));
    assert!(report.events.iter().all(|e| !e.is_control_or_write));
    assert!(report.events.iter().all(|e| {
        e.unit_or_addr
            .as_deref()
            .is_some_and(|s| !s.contains("addr="))
    }));
}

// ---------------------------------------------------------------------------
// S7comm
// ---------------------------------------------------------------------------

#[test]
fn s7comm_functions_and_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&s7_frame(0x01, 1, 0x04));
    payload.extend_from_slice(&s7_frame(0x01, 2, 0x05));
    payload.extend_from_slice(&s7_frame(0x01, 3, 0x1A));
    payload.extend_from_slice(&s7_frame(0x01, 4, 0x1E));
    payload.extend_from_slice(&s7_frame(0x01, 5, 0x28));
    payload.extend_from_slice(&s7_frame(0x01, 6, 0x29));
    payload.extend_from_slice(&s7_frame(0x03, 7, 0xF0));
    let pkt = tcp_packet(
        [10, 1, 0, 1],
        [10, 1, 0, 2],
        43000,
        102,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("s7", &[pkt]);
    assert_eq!(report.total_events, 7);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::S7comm)
    );
    let stop = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-S7-PLC-STOP")
        .expect("PLC stop");
    assert_eq!(stop.severity, Severity::Critical);
    assert_eq!(stop.attack_technique, "T0816");
    assert!(has_anomaly(&report, "ICS-S7-BLOCK-DOWNLOAD"));
    assert!(has_anomaly(&report, "ICS-S7-PLC-CONTROL"));
    assert!(has_anomaly(&report, "ICS-S7-WRITE-VAR"));
    let upload = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-S7-UPLOAD")
        .expect("upload");
    assert_eq!(upload.severity, Severity::Medium);
    assert_eq!(upload.attack_technique, "T0845");
}

#[test]
fn s7comm_userdata_header_is_10_bytes() {
    let frame = s7_frame(0x07, 42, 0x04);
    let parsed = super::parsers::parse_s7comm_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::S7comm);
    assert_eq!(parsed[0].function_code, None);
    assert_eq!(parsed[0].operation, "Userdata 通用操作");
    assert_eq!(parsed[0].addr_u16, None);
    let m = probe_ics_packet(TransportProto::Tcp, 40010, 102, &frame).expect("s7 userdata probe");
    assert_eq!(m.protocol, IcsProtocol::S7comm);
    assert_eq!(m.func_code, None);
}

#[test]
fn s7comm_userdata_prefix_and_ack_data_are_not_writes() {
    let param = [0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00];
    let userdata = s7_frame_with_param(0x07, 43, &param, &[]);
    let parsed = super::parsers::parse_s7comm_stream(&userdata);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::S7comm);
    assert_eq!(parsed[0].function_code, Some(4));
    assert!(parsed[0].operation.contains("CPU Functions/Read SZL"));
    assert!(parsed[0].operation.contains("sub=0x01"));
    assert!(parsed[0].detail.contains("method=0x11"));
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    for rosctr in [0x02u8, 0x03u8] {
        let ack = s7_frame_with_param(rosctr, 44, &param, &[]);
        let parsed = super::parsers::parse_s7comm_stream(&ack);
        assert!(
            parsed.iter().all(|f| !f.is_control_or_write),
            "rosctr=0x{rosctr:02X} with Userdata param must not be reported as write"
        );
        assert!(
            parsed.iter().all(|f| f.anomaly.is_none()),
            "rosctr=0x{rosctr:02X} with Userdata param must not emit a write anomaly"
        );
    }
}

// ---------------------------------------------------------------------------
// IEC-104
// ---------------------------------------------------------------------------

#[test]
fn iec104_frames_and_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&iec104_iframe(100, 1, 0)); // general interrogation
    payload.extend_from_slice(&iec104_iframe(45, 1, 100)); // single command
    payload.extend_from_slice(&iec104_iframe(50, 1, 101)); // setpoint float
    payload.extend_from_slice(&iec104_iframe(103, 1, 0)); // clock sync
    payload.extend_from_slice(&iec104_iframe(105, 1, 0)); // reset process
    payload.extend_from_slice(&iec104_uframe(0x13)); // STOPDT act
    payload.extend_from_slice(&iec104_uframe(0x07)); // STARTDT act
    let pkt = tcp_packet(
        [10, 2, 0, 1],
        [10, 2, 0, 2],
        44000,
        2404,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("iec104", &[pkt]);
    assert_eq!(report.total_events, 7);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::Iec104)
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.function_code == Some(45) && e.is_control_or_write)
    );
    let reset = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-IEC104-RESET-PROCESS")
        .expect("reset process");
    assert_eq!(reset.severity, Severity::Critical);
    assert_eq!(reset.attack_technique, "T0816");
    let stop = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-IEC104-STOPDT")
        .expect("stopdt");
    assert_eq!(stop.severity, Severity::High);
    assert_eq!(stop.attack_technique, "T0816");
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-IEC104-CONTROL-COMMAND")
            .count(),
        2
    );
    let clock = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-IEC104-CLOCK-SYNC")
        .expect("clock sync");
    assert_eq!(clock.severity, Severity::Low);
    assert_eq!(clock.attack_technique, "T0836");
}

#[test]
fn iec104_common_address_is_little_endian() {
    let frame = iec104_iframe(100, 0x1234, 0);
    let parsed = super::parsers::parse_iec104_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].addr_u16, Some(0x1234));
    assert!(
        parsed[0]
            .unit_or_addr
            .as_deref()
            .is_some_and(|s| s.contains("ca=4660"))
    );
    assert!(parsed[0].detail.contains("ca=4660"));
}

#[test]
fn iec104_actcon_confirmation_does_not_emit_control_anomaly() {
    let frame = iec104_iframe_cot(45, 1, 0, 7);
    let parsed = super::parsers::parse_iec104_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::Iec104);
    assert!(parsed[0].detail.contains("cot=0x07"));
    assert!(parsed[0].anomaly.is_none());
    assert!(!parsed[0].is_control_or_write);

    let pkt = tcp_packet(
        [10, 11, 0, 1],
        [10, 11, 0, 2],
        52000,
        2404,
        1000,
        0x18,
        &frame,
    );
    let report = analyze_packets("iec104_actcon", &[pkt]);
    assert_eq!(report.total_events, 1);
    assert_eq!(report.total_anomalies, 0);
    assert!(!report.events[0].is_control_or_write);
    assert!(!has_anomaly(&report, "ICS-IEC104-CONTROL-COMMAND"));
}

// ---------------------------------------------------------------------------
// DNP3
// ---------------------------------------------------------------------------

#[test]
fn dnp3_crc16_known_vector_and_corruption() {
    assert_eq!(dnp3_crc16(b"123456789"), 0xEA82);
    let frame = dnp3_frame(10, 1, 1);
    // Valid frame parses.
    assert_eq!(super::parsers::parse_dnp3_stream(&frame).len(), 1);
    // Corrupt a data byte -> block CRC mismatch.
    let mut bad_data = frame.clone();
    let data_pos = 10;
    bad_data[data_pos] ^= 0xFF;
    assert_eq!(super::parsers::parse_dnp3_stream(&bad_data).len(), 0);
    // Corrupt the header CRC -> frame rejected.
    let mut bad_header = frame.clone();
    bad_header[8] ^= 0xFF;
    assert_eq!(super::parsers::parse_dnp3_stream(&bad_header).len(), 0);
    // Truncated frame -> tolerated, no event.
    assert_eq!(
        super::parsers::parse_dnp3_stream(&frame[..frame.len() - 1]).len(),
        0
    );
}

#[test]
fn dnp3_link_length_semantics_single_and_multiblock() {
    use super::parsers::*;

    // Single block: 5 user bytes => LEN = 10.
    let single = dnp3_frame(10, 1, 1);
    assert_eq!(single[2], 10);
    assert_eq!(parse_dnp3_stream(&single).len(), 1);

    // Multi-block: 3 + 20 = 23 user bytes => LEN = 28 and two data CRC blocks.
    let multi = dnp3_frame_payload(0x81, &[0u8; 20]);
    assert_eq!(multi[2], 28);
    let parsed = parse_dnp3_stream(&multi);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(0x81));

    let mut concat = single.clone();
    concat.extend_from_slice(&multi);
    let parsed = parse_dnp3_stream(&concat);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].function_code, Some(1));
    assert_eq!(parsed[1].function_code, Some(0x81));

    // LEN < 5 is invalid even with a valid header CRC.
    let mut bad = Vec::new();
    bad.extend_from_slice(&[0x05, 0x64, 0x04, 0xC4]);
    bad.extend_from_slice(&10u16.to_le_bytes());
    bad.extend_from_slice(&1u16.to_le_bytes());
    let crc = dnp3_crc16(&bad[..8]);
    bad.extend_from_slice(&crc.to_le_bytes());
    assert!(parse_dnp3_stream(&bad).is_empty());
}

#[test]
fn dnp3_crc_failure_resyncs_to_following_valid_frame() {
    let valid = dnp3_frame(10, 1, 5);
    let mut data = vec![0x05, 0x64, 0x05, 0xC4, 0, 0, 0, 0, 0xFF, 0xFF];
    data.extend_from_slice(&valid);
    let parsed = super::parsers::parse_dnp3_stream(&data);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::Dnp3);
    assert_eq!(parsed[0].function_code, Some(5));
}

#[test]
fn dnp3_functions_and_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&dnp3_frame(10, 1, 1)); // read
    payload.extend_from_slice(&dnp3_frame(10, 1, 2)); // write
    payload.extend_from_slice(&dnp3_frame(10, 1, 3)); // select
    payload.extend_from_slice(&dnp3_frame(10, 1, 5)); // direct operate
    payload.extend_from_slice(&dnp3_frame(10, 1, 13)); // cold restart
    payload.extend_from_slice(&dnp3_frame(10, 1, 14)); // warm restart
    payload.extend_from_slice(&dnp3_frame(10, 1, 18)); // stop application
    let pkt = tcp_packet(
        [10, 3, 0, 1],
        [10, 3, 0, 2],
        45000,
        20000,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("dnp3_tcp", &[pkt]);
    assert_eq!(report.total_events, 7);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::Dnp3)
    );
    let restart = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-DNP3-RESTART-STOP")
        .expect("restart");
    assert_eq!(restart.severity, Severity::Critical);
    assert_eq!(restart.attack_technique, "T0816");
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-DNP3-RESTART-STOP")
            .count(),
        3
    );
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-DNP3-CROB")
            .count(),
        2
    );
    assert!(has_anomaly(&report, "ICS-DNP3-WRITE"));
    assert!(
        report
            .events
            .iter()
            .any(|e| e.function_code == Some(5) && e.is_control_or_write)
    );
}

#[test]
fn dnp3_udp_frame_parsed() {
    let pkt = udp_packet(
        [10, 3, 0, 1],
        [10, 3, 0, 2],
        46000,
        20000,
        &dnp3_frame(10, 1, 5),
    );
    let report = analyze_packets("dnp3_udp", &[pkt]);
    assert_eq!(report.total_events, 1);
    assert_eq!(report.events[0].protocol, IcsProtocol::Dnp3);
    assert_eq!(report.events[0].function_code, Some(5));
    assert!(has_anomaly(&report, "ICS-DNP3-CROB"));
}

#[test]
fn dnp3_response_skips_iin_bytes_before_object_group() {
    let frame = dnp3_frame_payload(0x81, &[0x00, 0x00, 0x3C, 0x01]);
    let parsed = super::parsers::parse_dnp3_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::Dnp3);
    assert_eq!(parsed[0].function_code, Some(0x81));
    assert_eq!(parsed[0].operation, "Response");
    assert!(
        parsed[0].detail.contains("group=obj60"),
        "detail={}",
        parsed[0].detail
    );
    assert!(!parsed[0].is_control_or_write);
}

// ---------------------------------------------------------------------------
// EtherNet/IP + CIP
// ---------------------------------------------------------------------------

fn enip_frame(service: u8) -> Vec<u8> {
    let cip = [service, 0x00, 0x20, 0x01, 0x24, 0x01];
    let mut cpf = Vec::new();
    cpf.extend_from_slice(&2u16.to_le_bytes());
    // Null address item.
    cpf.extend_from_slice(&0x0000u16.to_le_bytes());
    cpf.extend_from_slice(&0u16.to_le_bytes());
    // Unconnected data item.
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

#[test]
fn enip_cip_services_and_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&enip_frame(0x0E)); // Get Attribute Single
    payload.extend_from_slice(&enip_frame(0x02)); // Set Attributes All
    payload.extend_from_slice(&enip_frame(0x10)); // Set Attribute Single
    payload.extend_from_slice(&enip_frame(0x4D)); // Write Tag
    payload.extend_from_slice(&enip_frame(0x05)); // Reset
    payload.extend_from_slice(&enip_frame(0x07)); // Stop
    let pkt = tcp_packet(
        [10, 4, 0, 1],
        [10, 4, 0, 2],
        47000,
        44818,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("enip", &[pkt]);
    assert_eq!(report.total_events, 6);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::EtherNetIp)
    );
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-ENIP-RESET-STOP")
            .count(),
        2
    );
    let reset = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-ENIP-RESET-STOP")
        .expect("reset");
    assert_eq!(reset.severity, Severity::Critical);
    assert_eq!(reset.attack_technique, "T0816");
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-ENIP-SETATTR")
            .count(),
        2
    );
    assert!(has_anomaly(&report, "ICS-ENIP-WRITETAG"));
}

#[test]
fn enip_udp_implicit_io_cpf_and_strict_length() {
    let frame = enip_implicit_io_frame(7);
    let pkt = udp_packet([10, 4, 0, 1], [10, 4, 0, 2], 47100, 2222, &frame);
    let report = analyze_packets("enip_udp_implicit", &[pkt]);
    assert_eq!(report.total_events, 1);
    assert_eq!(report.events[0].protocol, IcsProtocol::EtherNetIp);
    assert_eq!(report.events[0].operation, "CIP 隐式 I/O");
    assert!(report.events[0].detail.contains("item_count=2"));
    assert!(!report.events[0].is_control_or_write);

    let mut trailing = frame.clone();
    trailing.push(0x00);
    assert!(super::parsers::parse_enip_implicit_io_stream(&trailing).is_empty());
    let mut bad_count = frame.clone();
    bad_count[0] = 9;
    assert!(super::parsers::parse_enip_implicit_io_stream(&bad_count).is_empty());
    let mut bad_len = frame.clone();
    bad_len[4] = 0xFF;
    assert!(super::parsers::parse_enip_implicit_io_stream(&bad_len).is_empty());

    // A 24-byte encapsulated frame must not be parsed as implicit I/O on UDP 2222.
    let old = udp_packet([10, 4, 0, 1], [10, 4, 0, 2], 47101, 2222, &enip_frame(0x4D));
    let report_old = analyze_packets("enip_udp_old", &[old]);
    assert_eq!(report_old.total_events, 0);
    assert!(probe_ics_packet(TransportProto::Udp, 47100, 2222, &enip_frame(0x4D)).is_none());
}

#[test]
fn enip_udp_connected_only_item_is_parsed() {
    let mut f = Vec::new();
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&0x00B1u16.to_le_bytes());
    f.extend_from_slice(&4u16.to_le_bytes());
    f.extend_from_slice(&[0x01, 0x00, 0xAA, 0xBB]);
    let parsed = super::parsers::parse_enip_implicit_io_stream(&f);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].detail.contains("connected=true"));
    assert!(
        probe_ics_packet(TransportProto::Udp, 47100, 2222, &f)
            .is_some_and(|m| m.protocol == IcsProtocol::EtherNetIp)
    );
}

// ---------------------------------------------------------------------------
// BACnet/IP
// ---------------------------------------------------------------------------

fn bacnet_frame(service: u8, with_network_addrs: bool) -> Vec<u8> {
    let mut npdu = Vec::new();
    npdu.push(0x01); // version
    if with_network_addrs {
        npdu.push(0x28); // DNET + SNET present
        npdu.extend_from_slice(&1u16.to_be_bytes());
        npdu.push(1);
        npdu.push(0x05);
        npdu.push(0xFF); // hop count
        npdu.extend_from_slice(&2u16.to_be_bytes());
        npdu.push(1);
        npdu.push(0x07);
    } else {
        npdu.push(0x04); // expecting reply
    }
    // Confirmed-Request APDU: type/flags, max segs/APDU, invoke id, service.
    npdu.extend_from_slice(&[0x00, 0x05, 0x01, service]);
    let total = 4 + npdu.len();
    let mut f = Vec::new();
    f.push(0x81);
    f.push(0x0A);
    f.extend_from_slice(&(total as u16).to_be_bytes());
    f.extend_from_slice(&npdu);
    f
}

#[test]
fn bacnet_forwarded_npdu_skips_6_byte_origin() {
    let npdu = [0x01u8, 0x04, 0x00, 0x05, 0x01, 12];
    let origin = [10, 5, 0, 9, 0xBA, 0xA2];
    let total = 4 + origin.len() + npdu.len();
    let mut frame = Vec::new();
    frame.push(0x81);
    frame.push(0x04);
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.extend_from_slice(&origin);
    frame.extend_from_slice(&npdu);
    let parsed = super::parsers::parse_bacnet_ip_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::BacnetIp);
    assert_eq!(parsed[0].function_code, Some(12));
    assert_eq!(parsed[0].operation, "ReadProperty");
    assert!(parsed[0].detail.contains("bvlc_func=0x04"));
}

#[test]
fn bacnet_ip_services_and_anomalies() {
    let services = [12u8, 14, 15, 16, 17, 20, 8];
    let packets: Vec<Vec<u8>> = services
        .iter()
        .enumerate()
        .map(|(i, &svc)| {
            udp_packet(
                [10, 5, 0, 1],
                [10, 5, 0, 2],
                48000 + i as u16,
                47808,
                &bacnet_frame(svc, i % 2 == 1),
            )
        })
        .collect();
    let report = analyze_packets("bacnet", &packets);
    assert_eq!(report.total_events, services.len() as u64);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::BacnetIp)
    );
    let reinit = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-BACNET-REINIT")
        .expect("reinit");
    assert_eq!(reinit.severity, Severity::Critical);
    assert_eq!(reinit.attack_technique, "T0816");
    let dcc = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-BACNET-DCC")
        .expect("dcc");
    assert_eq!(dcc.severity, Severity::Critical);
    assert_eq!(dcc.attack_technique, "T0814");
    assert_eq!(
        report
            .anomalies
            .iter()
            .filter(|a| a.rule_id == "ICS-BACNET-WRITE-PROPERTY")
            .count(),
        2
    );
}

#[test]
fn bacnet_network_layer_npdu_is_rejected() {
    let npdu = [0x01, 0x80, 0x00, 0x05];
    let total = 4 + npdu.len();
    let mut frame = vec![0x81, 0x0A];
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.extend_from_slice(&npdu);
    assert!(super::parsers::parse_bacnet_ip_stream(&frame).is_empty());

    let pkt = udp_packet([10, 5, 0, 1], [10, 5, 0, 2], 48000, 47808, &frame);
    let report = analyze_packets("bacnet_netlayer", &[pkt]);
    assert_eq!(report.total_events, 0);
}

// ---------------------------------------------------------------------------
// OPC UA Binary
// ---------------------------------------------------------------------------

fn opcua_message(kind: &[u8; 3], body: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(kind);
    f.push(b'F');
    f.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    f.extend_from_slice(body);
    f
}

fn opcua_string_body(prefix: &[u8], text: &str) -> Vec<u8> {
    let mut body = prefix.to_vec();
    body.extend_from_slice(&(text.len() as i32).to_le_bytes());
    body.extend_from_slice(text.as_bytes());
    body
}

fn opcua_hel(endpoint: &str) -> Vec<u8> {
    let prefix = [0u8; 20];
    opcua_message(b"HEL", &opcua_string_body(&prefix, endpoint))
}

fn opcua_opn(policy: &str) -> Vec<u8> {
    let prefix = 0x0000_0007u32.to_le_bytes();
    opcua_message(b"OPN", &opcua_string_body(&prefix, policy))
}

fn opcua_err(code: u32, reason: &str) -> Vec<u8> {
    opcua_message(b"ERR", &opcua_string_body(&code.to_le_bytes(), reason))
}

fn opcua_rhe(server_uri: &str, endpoint_url: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(server_uri.len() as i32).to_le_bytes());
    body.extend_from_slice(server_uri.as_bytes());
    body.extend_from_slice(&(endpoint_url.len() as i32).to_le_bytes());
    body.extend_from_slice(endpoint_url.as_bytes());
    opcua_message(b"RHE", &body)
}

#[test]
fn opcua_hel_opn_err_and_anomalies() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&opcua_hel("opc.tcp://10.6.0.2:4840"));
    payload.extend_from_slice(&opcua_opn(
        "http://opcfoundation.org/UA/SecurityPolicy#None",
    ));
    payload.extend_from_slice(&opcua_opn(
        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
    ));
    payload.extend_from_slice(&opcua_err(0x8001_0000, "Bad security checks failed"));
    let pkt = tcp_packet(
        [10, 6, 0, 1],
        [10, 6, 0, 2],
        49000,
        4840,
        1000,
        0x18,
        &payload,
    );
    let report = analyze_packets("opcua", &[pkt]);
    assert_eq!(report.total_events, 4);
    assert!(
        report
            .events
            .iter()
            .all(|e| e.protocol == IcsProtocol::OpcUa)
    );
    assert!(report.events[0].detail.contains("opc.tcp://10.6.0.2:4840"));
    assert!(report.events[1].detail.contains("SecurityPolicy#None"));
    let sec = report
        .anomalies
        .iter()
        .filter(|a| a.rule_id == "ICS-OPCUA-SECURITY-NONE")
        .collect::<Vec<_>>();
    assert_eq!(sec.len(), 1);
    assert_eq!(sec[0].severity, Severity::High);
    assert_eq!(sec[0].attack_technique, "T0842");
    let err = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-OPCUA-ERROR")
        .expect("opcua error");
    assert_eq!(err.severity, Severity::Low);
    assert_eq!(err.attack_technique, "T0814");
}

#[test]
fn opcua_stream_rejects_oversized_size_without_panic() {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"MSG");
    frame.push(b'F');
    frame.extend_from_slice(&u32::MAX.to_le_bytes());
    let parsed = super::parsers::parse_opcua_stream(&frame);
    assert!(parsed.is_empty());
}

#[test]
fn opcua_msg_channel_id_is_little_endian() {
    let frame = opcua_message(b"MSG", &0x0102_0304u32.to_le_bytes());
    let parsed = super::parsers::parse_opcua_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::OpcUa);
    assert_eq!(parsed[0].operation, "MSG 安全通道消息");
    assert_eq!(parsed[0].function_code, None);
    assert_eq!(
        parsed[0].unit_or_addr.as_deref(),
        Some("channel=0x01020304")
    );
    assert!(parsed[0].detail.contains("chunk=F"));
    assert!(parsed[0].detail.contains("channel_id=0x01020304"));
}

// ---------------------------------------------------------------------------
// TCP reassembly, parser tolerance, probe, cancellation
// ---------------------------------------------------------------------------

#[test]
fn tcp_reassembly_split_and_duplicate_segment() {
    let frame1 = modbus_read_frame(1, 1, 0);
    let frame2 = modbus_write_reg_frame(2, 1, 5, 9);
    let mut payload = Vec::new();
    payload.extend_from_slice(&frame1);
    payload.extend_from_slice(&frame2);
    let split = frame1.len() + 3;
    let part1 = payload[..split].to_vec();
    let part2 = payload[split..].to_vec();
    let src = [10, 7, 0, 1];
    let dst = [10, 7, 0, 2];
    let p1 = tcp_packet(src, dst, 50000, 502, 1000, 0x18, &part1);
    let p2 = tcp_packet(
        src,
        dst,
        50000,
        502,
        1000 + part1.len() as u32,
        0x18,
        &part2,
    );
    let p3 = tcp_packet(src, dst, 50000, 502, 1000, 0x18, &part1);
    let report = analyze_packets("reassembly", &[p1, p2, p3]);
    assert_eq!(report.total_events, 2);
    assert_eq!(report.events[0].function_code, Some(3));
    assert_eq!(report.events[1].function_code, Some(6));
    assert_eq!(report.events[0].stream_id, report.events[1].stream_id);
    assert!(report.events[0].stream_id.is_some());
}

#[test]
fn tcp_reassembly_out_of_order_uses_earliest_seq() {
    let frame1 = modbus_read_frame(1, 1, 0);
    let frame2 = modbus_write_reg_frame(2, 1, 5, 9);
    let mut payload = Vec::new();
    payload.extend_from_slice(&frame1);
    payload.extend_from_slice(&frame2);
    let split = frame1.len() + 3;
    let part1 = payload[..split].to_vec();
    let part2 = payload[split..].to_vec();
    let src = [10, 7, 1, 1];
    let dst = [10, 7, 1, 2];
    let seq1 = 2000u32;
    let p_later = tcp_packet(
        src,
        dst,
        50001,
        502,
        seq1 + part1.len() as u32,
        0x18,
        &part2,
    );
    let p_earlier = tcp_packet(src, dst, 50001, 502, seq1, 0x18, &part1);
    let report = analyze_packets("reassembly_ooo", &[p_later, p_earlier]);
    assert_eq!(report.total_events, 2);
    assert_eq!(report.events[0].function_code, Some(3));
    assert_eq!(report.events[1].function_code, Some(6));
    assert_eq!(report.events[0].stream_id, report.events[1].stream_id);
}

#[test]
fn parsers_tolerate_garbage_and_truncated_frames() {
    use super::parsers::*;

    let mut modbus_buf = vec![0xAA, 0xBB];
    modbus_buf.extend_from_slice(&modbus_write_reg_frame(1, 1, 1, 2));
    let truncated_modbus = modbus_read_frame(2, 1, 3);
    modbus_buf.extend_from_slice(&truncated_modbus[..5]);
    assert_eq!(parse_modbus_tcp_stream(&modbus_buf).len(), 1);

    let s7 = s7_frame(0x01, 1, 0x05);
    assert_eq!(parse_s7comm_stream(&s7[..s7.len() - 2]).len(), 0);
    let mut s7_with_garbage = vec![0x99, 0x98];
    s7_with_garbage.extend_from_slice(&s7_frame(0x01, 1, 0x04));
    assert_eq!(parse_s7comm_stream(&s7_with_garbage).len(), 1);

    let iec = iec104_iframe(45, 1, 0);
    assert_eq!(parse_iec104_stream(&iec[..iec.len() - 1]).len(), 0);
    let mut iec_with_garbage = vec![0x00, 0x11];
    iec_with_garbage.extend_from_slice(&iec);
    assert_eq!(parse_iec104_stream(&iec_with_garbage).len(), 1);

    let dnp = dnp3_frame(10, 1, 5);
    assert_eq!(parse_dnp3_stream(&dnp[..dnp.len() - 1]).len(), 0);

    let enip = enip_frame(0x05);
    assert_eq!(parse_enip_stream(&enip[..enip.len() - 1]).len(), 0);

    let bac = bacnet_frame(15, false);
    assert_eq!(parse_bacnet_ip_stream(&bac[..bac.len() - 1]).len(), 0);

    let ua = opcua_hel("opc.tcp://x:4840");
    assert_eq!(parse_opcua_stream(&ua[..ua.len() - 1]).len(), 0);
}

#[test]
fn probe_ics_packet_covers_all_protocols() {
    let modbus = modbus_read_frame(1, 1, 7);
    let m = probe_ics_packet(TransportProto::Tcp, 40000, 502, &modbus).expect("modbus probe");
    assert_eq!(m.protocol, IcsProtocol::ModbusTcp);
    assert_eq!(m.func_code, Some(3));
    assert_eq!(m.unit_or_addr, Some(1));

    let s7 = s7_frame(0x01, 3, 0x04);
    let m = probe_ics_packet(TransportProto::Tcp, 40001, 102, &s7).expect("s7 probe");
    assert_eq!(m.protocol, IcsProtocol::S7comm);
    assert_eq!(m.func_code, Some(0x04));

    let iec = iec104_iframe(45, 9, 100);
    let m = probe_ics_packet(TransportProto::Tcp, 40002, 2404, &iec).expect("iec probe");
    assert_eq!(m.protocol, IcsProtocol::Iec104);
    assert_eq!(m.func_code, Some(45));
    assert_eq!(m.unit_or_addr, Some(9));

    let dnp = dnp3_frame(77, 1, 1);
    let m = probe_ics_packet(TransportProto::Udp, 40003, 20000, &dnp).expect("dnp3 probe");
    assert_eq!(m.protocol, IcsProtocol::Dnp3);
    assert_eq!(m.func_code, Some(1));
    assert_eq!(m.unit_or_addr, Some(77));

    let enip = enip_frame(0x0E);
    let m = probe_ics_packet(TransportProto::Tcp, 40004, 44818, &enip).expect("enip probe");
    assert_eq!(m.protocol, IcsProtocol::EtherNetIp);
    assert_eq!(m.func_code, Some(0x0E));
    let implicit = enip_implicit_io_frame(9);
    let m_udp =
        probe_ics_packet(TransportProto::Udp, 40004, 2222, &implicit).expect("enip udp implicit");
    assert_eq!(m_udp.protocol, IcsProtocol::EtherNetIp);
    assert!(
        probe_ics_packet(TransportProto::Udp, 40004, 2222, &enip).is_none(),
        "encapsulated frame on UDP 2222 must not parse as implicit I/O"
    );

    let bac = bacnet_frame(12, false);
    let m = probe_ics_packet(TransportProto::Udp, 40005, 47808, &bac).expect("bacnet probe");
    assert_eq!(m.protocol, IcsProtocol::BacnetIp);
    assert_eq!(m.func_code, Some(12));

    let ua = opcua_hel("opc.tcp://10.0.0.5:4840");
    let m = probe_ics_packet(TransportProto::Tcp, 40006, 4840, &ua).expect("opcua probe");
    assert_eq!(m.protocol, IcsProtocol::OpcUa);

    assert!(probe_ics_packet(TransportProto::Tcp, 40000, 9999, &modbus).is_none());
    assert!(probe_ics_packet(TransportProto::Tcp, 40000, 502, &[]).is_none());
    let mut bad_dnp = dnp;
    bad_dnp[8] ^= 0xFF;
    assert!(probe_ics_packet(TransportProto::Udp, 40003, 20000, &bad_dnp).is_none());
}

#[test]
fn analyze_ics_respects_cancellation() {
    let pkt = tcp_packet(
        [10, 8, 0, 1],
        [10, 8, 0, 2],
        51000,
        502,
        1000,
        0x18,
        &modbus_read_frame(1, 1, 0),
    );
    let path = write_pcap("cancel", &[pkt]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).expect("index");
    let cancel = AtomicBool::new(true);
    let report = analyze_ics_cancellable(&index, Some(&cancel)).expect("analyze");
    let _ = fs::remove_file(&path);
    assert_eq!(report.total_events, 0);
    assert!(report.notes.iter().any(|n| n.contains("取消")));
}

#[test]
fn tcp_stream_collection_enforces_byte_and_segment_caps() {
    // Per-direction byte cap: 9 * 60_000 bytes exceed MAX_ICS_STREAM_BYTES * 2.
    let src = [10, 9, 0, 1];
    let dst = [10, 9, 0, 2];
    let mut big_packets = Vec::new();
    let big_payload = vec![0x00u8; 60_000];
    for i in 0..9u32 {
        big_packets.push(tcp_packet(
            src,
            dst,
            55000,
            502,
            1000 + i * 60_000,
            0x18,
            &big_payload,
        ));
    }
    let report = analyze_packets("ics_byte_cap", &big_packets);
    assert!(report.scan_truncated);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("分段超过单方向上限"))
    );

    // Per-direction segment count cap: more than 4_096 one-byte segments.
    let mut many_packets = Vec::new();
    for i in 0..=MAX_REASM_SEGMENTS_PER_DIR as u32 {
        many_packets.push(tcp_packet(
            [10, 9, 1, 1],
            [10, 9, 1, 2],
            55001,
            502,
            5000 + i,
            0x18,
            &[0x00],
        ));
    }
    let report = analyze_packets("ics_seg_cap", &many_packets);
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
fn dnp3_fake_header_bad_crc_does_not_stop_before_valid_frame() {
    let fake_header = [0x05u8, 0x64, 0xFF, 0xC4, 0, 0, 0, 0];
    let bad_crc = dnp3_crc16(&fake_header) ^ 0xFFFF;
    let mut data = fake_header.to_vec();
    data.extend_from_slice(&bad_crc.to_le_bytes());
    data.extend_from_slice(&dnp3_frame(10, 1, 5));
    let parsed = super::parsers::parse_dnp3_stream(&data);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(5));
    assert_eq!(parsed[0].operation, "Direct Operate");
}

#[test]
fn iec104_s_format_and_strict_probe() {
    let s_frame = vec![0x68, 0x04, 0x01, 0x00, 0x08, 0x00];
    let parsed = super::parsers::parse_iec104_stream(&s_frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::Iec104);
    assert_eq!(parsed[0].operation, "S-Frame 监视确认");
    assert!(parsed[0].detail.contains("rx_seq=4"));
    assert!(parsed[0].function_code.is_none());
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    let probe =
        probe_ics_packet(TransportProto::Tcp, 40002, 2404, &s_frame).expect("S-frame probe");
    assert_eq!(probe.protocol, IcsProtocol::Iec104);
    // Invalid 0x68 frame must not be accepted by a lenient probe fallback.
    assert!(
        probe_ics_packet(
            TransportProto::Tcp,
            40002,
            2404,
            &[0x68, 0x04, 0x02, 0x00, 0x00, 0x00]
        )
        .is_none()
    );
}

#[test]
fn loopback_ics_packet_does_not_double_device_count() {
    let pkt = tcp_packet(
        [10, 12, 0, 1],
        [10, 12, 0, 1],
        53000,
        502,
        1000,
        0x18,
        &modbus_read_frame(1, 1, 0),
    );
    let report = analyze_packets("ics_loopback", &[pkt]);
    assert_eq!(report.total_events, 1);
    assert_eq!(report.devices.len(), 1);
    assert_eq!(report.devices[0].ip, "10.12.0.1");
    assert_eq!(report.devices[0].event_count, 1);
    assert_eq!(report.devices[0].write_or_control_count, 0);
}

#[test]
fn protocol_helpers_have_stable_names() {
    assert_eq!(IcsProtocol::ModbusTcp.short_name(), "modbus");
    assert_eq!(IcsProtocol::S7comm.short_name(), "s7comm");
    assert_eq!(IcsProtocol::Iec104.short_name(), "iec104");
    assert_eq!(IcsProtocol::Dnp3.short_name(), "dnp3");
    assert_eq!(IcsProtocol::EtherNetIp.short_name(), "enip");
    assert_eq!(IcsProtocol::BacnetIp.short_name(), "bacnet");
    assert_eq!(IcsProtocol::OpcUa.short_name(), "opcua");
    assert_eq!(IcsProtocol::ModbusTcp.label(), "Modbus TCP");
    assert_eq!(IcsProtocol::EtherNetIp.label(), "EtherNet/IP + CIP");
}

#[test]
fn opcua_msg_and_minimum_body_lengths_enforced() {
    use super::parsers::*;

    let msg = opcua_message(b"MSG", &[0x07, 0x00, 0x00, 0x00, 0xAA]);
    let parsed = parse_opcua_stream(&msg);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::OpcUa);
    assert_eq!(parsed[0].operation, "MSG 安全通道消息");
    assert!(parsed[0].detail.contains("chunk=F"));
    assert!(parsed[0].detail.contains("channel_id=0x00000007"));
    assert!(
        probe_ics_packet(TransportProto::Tcp, 40006, 4840, &msg)
            .is_some_and(|m| m.protocol == IcsProtocol::OpcUa)
    );

    let short_hel = opcua_message(b"HEL", &[0u8; 23]);
    assert!(parse_opcua_stream(&short_hel).is_empty());
    assert!(probe_ics_packet(TransportProto::Tcp, 40006, 4840, &short_hel).is_none());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"HEL", &[0u8; 24])).len(),
        1
    );

    assert!(parse_opcua_stream(&opcua_message(b"ACK", &[0u8; 19])).is_empty());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"ACK", &[0u8; 20])).len(),
        1
    );
    assert!(parse_opcua_stream(&opcua_message(b"ERR", &[0u8; 7])).is_empty());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"ERR", &[0u8; 8])).len(),
        1
    );
    assert!(parse_opcua_stream(&opcua_message(b"OPN", &[0u8; 7])).is_empty());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"OPN", &[0u8; 8])).len(),
        1
    );
    assert!(parse_opcua_stream(&opcua_message(b"CLO", &[0u8; 3])).is_empty());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"CLO", &[0u8; 4])).len(),
        1
    );
    assert!(parse_opcua_stream(&opcua_message(b"MSG", &[0u8; 3])).is_empty());
    assert_eq!(
        parse_opcua_stream(&opcua_message(b"MSG", &[0u8; 4])).len(),
        1
    );
}

#[test]
fn opcua_rhe_parses_both_strings_and_rejects_truncation() {
    use super::parsers::*;

    let frame = opcua_rhe("urn:server", "opc.tcp://10.0.0.5:4840");
    let parsed = parse_opcua_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, IcsProtocol::OpcUa);
    assert_eq!(parsed[0].operation, "RHE ReverseHello");
    assert!(parsed[0].detail.contains("urn:server"));
    assert!(parsed[0].detail.contains("opc.tcp://10.0.0.5:4840"));
    assert_eq!(
        parsed[0].unit_or_addr.as_deref(),
        Some("opc.tcp://10.0.0.5:4840")
    );

    // Body shorter than 8 bytes is rejected.
    assert!(parse_opcua_stream(&opcua_message(b"RHE", &[0u8; 7])).is_empty());

    // Only ServerUri present (missing EndpointUrl) is rejected.
    let server_only = opcua_string_body(&[], "urn:server");
    assert!(parse_opcua_stream(&opcua_message(b"RHE", &server_only)).is_empty());

    // ServerUri present but EndpointUrl truncated is rejected.
    let mut bad_body = Vec::new();
    bad_body.extend_from_slice(&9i32.to_le_bytes());
    bad_body.extend_from_slice(b"urn:serve");
    bad_body.extend_from_slice(&20i32.to_le_bytes());
    bad_body.extend_from_slice(b"short");
    assert!(parse_opcua_stream(&opcua_message(b"RHE", &bad_body)).is_empty());

    // Stream-level truncation of a valid RHE frame is tolerated without event.
    assert!(parse_opcua_stream(&frame[..frame.len() - 1]).is_empty());
}

#[test]
fn s7comm_userdata_header_and_request_response_gating() {
    use super::parsers::*;

    let userdata = s7_frame_with_param(
        0x07,
        7,
        &[0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00],
        &[],
    );
    let parsed = parse_s7comm_stream(&userdata);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].operation.contains("CPU Functions/Read SZL"));
    assert!(parsed[0].operation.contains("sub=0x01"));
    assert_eq!(parsed[0].function_code, Some(0x04));
    assert!(parsed[0].detail.contains("method=0x11"));
    assert!(!parsed[0].is_control_or_write);
    assert_eq!(parsed[0].addr_u16, None);

    let userdata_resp = s7_frame_with_param(
        0x07,
        71,
        &[0x00, 0x01, 0x12, 0x04, 0x12, 0x44, 0x01, 0x00],
        &[],
    );
    let parsed = parse_s7comm_stream(&userdata_resp);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(0x04));
    assert!(parsed[0].detail.contains("method=0x12"));
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    let cyclic = s7_frame_with_param(
        0x07,
        8,
        &[0x00, 0x01, 0x12, 0x04, 0x11, 0x42, 0x01, 0x00],
        &[],
    );
    let parsed = parse_s7comm_stream(&cyclic);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].operation.contains("Cyclic Data"));
    assert_eq!(parsed[0].function_code, Some(0x02));

    let block = s7_frame_with_param(
        0x07,
        9,
        &[0x00, 0x01, 0x12, 0x04, 0x11, 0x43, 0x01, 0x00],
        &[],
    );
    let parsed = parse_s7comm_stream(&block);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(0x03));
    assert!(parsed[0].is_control_or_write);

    // Response method (0x12) must never set the write flag even for Block Functions.
    let block_resp = s7_frame_with_param(
        0x07,
        91,
        &[0x00, 0x01, 0x12, 0x04, 0x12, 0x43, 0x01, 0x00],
        &[],
    );
    let parsed = parse_s7comm_stream(&block_resp);
    assert_eq!(parsed.len(), 1);
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    let job = s7_frame(0x01, 10, 0x05);
    let parsed = parse_s7comm_stream(&job);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].operation, "Write Var");
    assert!(parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_some());
    assert_eq!(parsed[0].addr_u16, None);

    let ack_data = s7_frame(0x03, 10, 0x05);
    let parsed = parse_s7comm_stream(&ack_data);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].operation, "Write Var");
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    let ack = s7_frame(0x02, 10, 0x29);
    let parsed = parse_s7comm_stream(&ack);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].operation, "PLC Stop");
    assert!(!parsed[0].is_control_or_write);
    assert!(parsed[0].anomaly.is_none());

    let mut out_of_bounds = s7_frame(0x01, 11, 0x04);
    out_of_bounds[13] = 0x01;
    out_of_bounds[14] = 0x00;
    assert!(parse_s7comm_stream(&out_of_bounds).is_empty());
}

#[test]
fn s7comm_userdata_multi_group_method_layout() {
    use super::parsers::*;

    let cases: [(u8, &str, bool); 6] = [
        (0x01, "Programmer", false),
        (0x02, "Cyclic Data", false),
        (0x03, "Block Functions", true),
        (0x04, "CPU Functions/Read SZL", false),
        (0x05, "Security", false),
        (0x07, "Time Functions", false),
    ];
    for (group, name, is_write) in cases {
        let param = [0x00u8, 0x01, 0x12, 0x04, 0x11, 0x40 | group, 0x02, 0x00];
        let frame = s7_frame_with_param(0x07, 100 + u16::from(group), &param, &[]);
        let parsed = parse_s7comm_stream(&frame);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].function_code, Some(u16::from(group)));
        assert!(
            parsed[0].operation.contains(name),
            "operation={}",
            parsed[0].operation
        );
        assert!(parsed[0].operation.contains("sub=0x02"));
        assert_eq!(parsed[0].is_control_or_write, is_write);
        assert!(parsed[0].anomaly.is_none());

        let response_param = [0x00u8, 0x01, 0x12, 0x04, 0x12, 0x40 | group, 0x02, 0x00];
        let response = s7_frame_with_param(0x07, 200 + u16::from(group), &response_param, &[]);
        let parsed = parse_s7comm_stream(&response);
        assert_eq!(parsed.len(), 1);
        assert!(!parsed[0].is_control_or_write);
        assert!(parsed[0].anomaly.is_none());
    }

    // A Userdata parameter with only the mandatory 5 header bytes parses with sub=0.
    let short_header = s7_frame_with_param(0x07, 300, &[0x00, 0x01, 0x12, 0x01, 0x11], &[]);
    let parsed = parse_s7comm_stream(&short_header);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(0));
    assert!(parsed[0].operation.contains("sub=0x00"));
}

#[test]
fn iec104_cot_confirmation_and_strict_frames() {
    use super::parsers::*;

    let activation = iec104_iframe_cot(45, 1, 10, 6);
    let parsed = parse_iec104_stream(&activation);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].anomaly.is_some());
    for cot in [7u8, 9, 10] {
        let frame = iec104_iframe_cot(45, 1, 10, cot);
        let parsed = parse_iec104_stream(&frame);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].anomaly.is_none(), "cot={cot} must not alert");
        assert!(
            !parsed[0].is_control_or_write,
            "cot={cot} confirmation must not set write flag"
        );
    }

    // Clock sync requires activation COT; confirmations must not write or alert.
    for cot in [7u8, 9, 10] {
        let frame = iec104_iframe_cot(103, 1, 0, cot);
        let parsed = parse_iec104_stream(&frame);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].anomaly.is_none());
        assert!(!parsed[0].is_control_or_write);
    }
    let clock_act = iec104_iframe_cot(103, 1, 0, 6);
    let parsed = parse_iec104_stream(&clock_act);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].is_control_or_write);
    assert_eq!(
        parsed[0].anomaly.as_ref().map(|a| a.rule_id),
        Some("ICS-IEC104-CLOCK-SYNC")
    );
    let deactivation = iec104_iframe_cot(105, 1, 0, 8);
    let parsed = parse_iec104_stream(&deactivation);
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed[0].anomaly.as_ref().map(|a| a.rule_id),
        Some("ICS-IEC104-RESET-PROCESS")
    );
    let reset_con = iec104_iframe_cot(105, 1, 0, 7);
    let parsed = parse_iec104_stream(&reset_con);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].anomaly.is_none());

    assert_eq!(
        parse_iec104_stream(&[0x68, 0x04, 0x01, 0x00, 0x08, 0x00]).len(),
        1
    );
    assert!(parse_iec104_stream(&[0x68, 0x04, 0x01, 0x01, 0x00, 0x00]).is_empty());
    assert!(parse_iec104_stream(&[0x68, 0x04, 0x01, 0x00, 0x01, 0x00]).is_empty());
    assert_eq!(
        parse_iec104_stream(&[0x68, 0x04, 0x13, 0x00, 0x00, 0x00]).len(),
        1
    );
    assert!(parse_iec104_stream(&[0x68, 0x04, 0x13, 0x01, 0x00, 0x00]).is_empty());

    let mut zero_vsq = iec104_iframe(100, 1, 0);
    zero_vsq[7] = 0x00;
    assert!(parse_iec104_stream(&zero_vsq).is_empty());
    let short_asdu = vec![0x68, 0x08, 0x02, 0x00, 0x02, 0x00, 100, 0x01, 0x06, 0x00];
    assert!(parse_iec104_stream(&short_asdu).is_empty());
}

#[test]
fn iec104_asdu_length_depends_on_type_and_vsq() {
    use super::parsers::*;

    // M_EI_NA_1 (type 70) carries a 3-byte IOA + 1-byte COI (10-byte ASDU).
    let mei = iec104_mei_frame(6, 0x1234, 0);
    let parsed = parse_iec104_stream(&mei);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].function_code, Some(70));
    assert_eq!(parsed[0].addr_u16, Some(0x1234));
    assert!(parsed[0].detail.contains("ca=4660"));
    assert!(!parsed[0].is_control_or_write);

    // Header-only 6-byte ASDU (missing COI) must be rejected.
    let asdu6 = [70u8, 0x01, 0x06, 0x00, 0x34, 0x12];
    let mut f = vec![0x68, (4 + asdu6.len()) as u8, 0x02, 0x00, 0x02, 0x00];
    f.extend_from_slice(&asdu6);
    assert!(parse_iec104_stream(&f).is_empty());

    // Type 45 needs header(6) + IOA(3) + command value(1) = 10 bytes.
    let asdu9 = [45u8, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    let mut f9 = vec![0x68, (4 + asdu9.len()) as u8, 0x02, 0x00, 0x02, 0x00];
    f9.extend_from_slice(&asdu9);
    assert!(parse_iec104_stream(&f9).is_empty());
    let mut asdu10 = asdu9.to_vec();
    asdu10.push(0x01);
    let mut f10 = vec![0x68, (4 + asdu10.len()) as u8, 0x02, 0x00, 0x02, 0x00];
    f10.extend_from_slice(&asdu10);
    assert_eq!(parse_iec104_stream(&f10).len(), 1);

    // VSQ count=2 needs room for two single-point objects (IOA+value each).
    let asdu_one = [1u8, 0x02, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mut f_one = vec![0x68, (4 + asdu_one.len()) as u8, 0x02, 0x00, 0x02, 0x00];
    f_one.extend_from_slice(&asdu_one);
    assert!(parse_iec104_stream(&f_one).is_empty());
}

#[test]
fn modbus_lengths_exception_and_fc17_write_addr() {
    use super::parsers::*;

    let pdu = [0x17u8, 0, 0, 0, 1, 0x12, 0x34, 0, 1, 0x02, 0, 0];
    let frame = modbus_frame(1, 1, &pdu);
    let parsed = parse_modbus_tcp_stream(&frame);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].modbus_start_addr, Some(0x1234));
    assert!(parsed[0].detail.contains("start_addr=4660"));
    assert!(parsed[0].is_control_or_write);

    for fc in [0x05u8, 0x06, 0x0F, 0x10, 0x16, 0x17] {
        assert!(
            parse_modbus_tcp_stream(&modbus_frame(1, 1, &[fc])).is_empty(),
            "single-byte FC 0x{fc:02X} must be rejected"
        );
    }
    assert!(parse_modbus_tcp_stream(&modbus_frame(1, 1, &[0x83])).is_empty());
    assert!(parse_modbus_tcp_stream(&modbus_frame(1, 1, &[0x83, 0x02, 0x00])).is_empty());
    assert_eq!(
        parse_modbus_tcp_stream(&modbus_frame(1, 1, &[0x83, 0x02])).len(),
        1
    );

    let bad_mbap = [0u8, 0, 0, 0, 0, 255, 1];
    assert!(parse_modbus_tcp_stream(&bad_mbap).is_empty());
}

#[test]
fn enip_cpf_item_bounds_and_short_cip_rejected() {
    use super::parsers::*;

    let valid = enip_frame(0x0E);
    assert_eq!(parse_enip_stream(&valid).len(), 1);

    let mut overlong_item = valid.clone();
    overlong_item[38] = overlong_item[38].wrapping_add(1);
    assert!(parse_enip_stream(&overlong_item).is_empty());

    let cip = [0x0Eu8];
    let mut cpf = Vec::new();
    cpf.extend_from_slice(&2u16.to_le_bytes());
    cpf.extend_from_slice(&0u16.to_le_bytes());
    cpf.extend_from_slice(&0u16.to_le_bytes());
    cpf.extend_from_slice(&0x00B2u16.to_le_bytes());
    cpf.extend_from_slice(&(cip.len() as u16).to_le_bytes());
    cpf.extend_from_slice(&cip);
    let mut short_cip = Vec::new();
    short_cip.extend_from_slice(&0x006Fu16.to_le_bytes());
    short_cip.extend_from_slice(&((cpf.len() + 6) as u16).to_le_bytes());
    short_cip.extend_from_slice(&0u32.to_le_bytes());
    short_cip.extend_from_slice(&0u32.to_le_bytes());
    short_cip.extend_from_slice(&[0u8; 8]);
    short_cip.extend_from_slice(&0u32.to_le_bytes());
    short_cip.extend_from_slice(&[0u8; 6]);
    short_cip.extend_from_slice(&cpf);
    assert!(parse_enip_stream(&short_cip).is_empty());
}

#[test]
fn bacnet_network_message_and_dnp3_response_iin_group() {
    use super::parsers::*;

    let mut network_msg = bacnet_frame(12, false);
    network_msg[5] |= 0x80;
    assert!(parse_bacnet_ip_stream(&network_msg).is_empty());

    let response = dnp3_frame_payload(0x81, &[0x00, 0x00, 0x3C, 0x01]);
    let parsed = parse_dnp3_stream(&response);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].detail.contains("group=obj60"));

    let request = dnp3_frame_payload(1, &[0x3C, 0x01, 0x00]);
    let parsed = parse_dnp3_stream(&request);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].detail.contains("group=obj60"));
}

#[test]
fn loopback_device_counted_once_and_modbus_exception_flow_key() {
    let loopback = tcp_packet(
        [127, 0, 0, 1],
        [127, 0, 0, 1],
        40000,
        502,
        1000,
        0x18,
        &modbus_read_frame(1, 1, 0),
    );
    let report = analyze_packets("ics_loopback", &[loopback]);
    assert_eq!(report.total_events, 1);
    let device = report
        .devices
        .iter()
        .find(|d| d.ip == "127.0.0.1")
        .expect("loopback device");
    assert_eq!(device.event_count, 1);

    let mut flow_a = Vec::new();
    for tid in 1..=3u16 {
        flow_a.extend_from_slice(&modbus_frame(tid, 1, &[0x83, 0x02]));
    }
    let mut flow_b = Vec::new();
    for tid in 4..=6u16 {
        flow_b.extend_from_slice(&modbus_frame(tid, 1, &[0x83, 0x02]));
    }
    let mut flow_a_more = Vec::new();
    for tid in 7..=8u16 {
        flow_a_more.extend_from_slice(&modbus_frame(tid, 1, &[0x83, 0x02]));
    }
    let packets = vec![
        tcp_packet(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            502,
            40000,
            1000,
            0x18,
            &flow_a,
        ),
        tcp_packet(
            [10, 0, 0, 2],
            [10, 0, 0, 3],
            502,
            40001,
            1000,
            0x18,
            &flow_b,
        ),
        tcp_packet(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            502,
            40002,
            1000,
            0x18,
            &flow_a_more,
        ),
    ];
    let report = analyze_packets("ics_exc_flow", &packets);
    let anomaly = report
        .anomalies
        .iter()
        .find(|a| a.rule_id == "ICS-MODBUS-EXC-BURST")
        .expect("exception burst anomaly");
    assert_eq!(anomaly.count, 5);
    assert!(anomaly.detail.contains("累计返回"));
    assert!(!anomaly.detail.contains("连续返回"));
}

#[test]
fn notes_are_bounded_and_reassembly_truncation_sets_flag() {
    let pkt = tcp_packet(
        [10, 11, 0, 1],
        [10, 11, 0, 2],
        52000,
        502,
        1000,
        0x18,
        &modbus_read_frame(1, 1, 0),
    );
    let path = write_pcap("ics_notes", &[pkt]);
    let file = std::fs::File::open(&path).expect("open temp pcap");
    let mut analyzer = Analyzer::new(file, None);
    for i in 0..100 {
        analyzer.push_note(format!("note {i}"));
    }
    assert_eq!(analyzer.notes.len(), MAX_ICS_NOTES);
    let last = analyzer.notes.last().expect("summary note");
    assert!(last.contains("条提示"));
    assert!(last.contains("37"));
    let _ = fs::remove_file(&path);

    let frame1 = modbus_read_frame(1, 1, 0);
    let frame2 = modbus_read_frame(2, 1, 1);
    let p1 = tcp_packet(
        [10, 12, 0, 1],
        [10, 12, 0, 2],
        53000,
        502,
        1000,
        0x18,
        &frame1,
    );
    let p2 = tcp_packet(
        [10, 12, 0, 1],
        [10, 12, 0, 2],
        53000,
        502,
        0x8000_0000,
        0x18,
        &frame2,
    );
    let report = analyze_packets("ics_reasm_trunc", &[p1, p2]);
    assert!(report.scan_truncated);
    assert!(report.notes.iter().any(|n| n.contains("重组超过单流上限")));
}
