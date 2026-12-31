#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

fn tmp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fw_cli_m3_{}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_http_pcap(path: &Path, dst_ip: [u8; 4], req: &[u8], resp: &[u8]) {
    let mut buf = Vec::new();
    // Global header (LE, microsec, snaplen=65535, linktype=1 Ethernet)
    buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());

    let push_pkt = |out: &mut Vec<u8>,
                    ts_sec: u32,
                    src_ip: [u8; 4],
                    dst_ip: [u8; 4],
                    sp: u16,
                    dp: u16,
                    seq: u32,
                    ack: u32,
                    payload: &[u8]| {
        let tcp_len = 20 + payload.len();
        let ip_len = 20 + tcp_len;
        let mut frame = Vec::with_capacity(14 + ip_len);
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&(ip_len as u16).to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(64);
        frame.push(6);
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&sp.to_be_bytes());
        frame.extend_from_slice(&dp.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ack.to_be_bytes());
        frame.push(0x50);
        frame.push(0x18);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(payload);

        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    };

    push_pkt(
        &mut buf,
        1_700_000_001,
        [10, 0, 0, 5],
        dst_ip,
        50001,
        80,
        1,
        1,
        req,
    );
    push_pkt(
        &mut buf,
        1_700_000_002,
        dst_ip,
        [10, 0, 0, 5],
        80,
        50001,
        1,
        1 + req.len() as u32,
        resp,
    );
    std::fs::write(path, buf).unwrap();
}

#[test]
fn cli_ioc_matches_csv_eve_and_sigma_yaml() {
    let dir = tmp_dir("ioc");
    let pcap = dir.join("sample.pcap");
    let body = b"benign-handoff-content";
    let body_sha = hex::encode(Sha256::digest(body));
    let req = b"GET /gate/status?k=1 HTTP/1.1\r\nHost: c2.example.test\r\nUser-Agent: TestRunner/1.0\r\n\r\n";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"sample.txt\"\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    write_http_pcap(&pcap, [198, 51, 100, 42], req, resp.as_bytes());

    let csv_rules = dir.join("iocs.csv");
    std::fs::write(
        &csv_rules,
        format!(
            "ip,domain,sha256,process,pid,source,label,severity\n198.51.100.42,c2.example.test,{body_sha},agent.bin,321,host_timeline,IOC Match,high\n"
        ),
    )
    .unwrap();

    let sigma_yaml = dir.join("rule.yml");
    std::fs::write(
        &sigma_yaml,
        "title: Benign TestRunner Gate\nid: cli-sigma-01\nlevel: medium\ntags:\n  - attack.t1071\ndetection:\n  selection:\n    http.user_agent|contains: TestRunner\n    http.uri|startswith: /gate/\n  condition: selection\n",
    )
    .unwrap();

    let eve_jsonl = dir.join("eve.json");
    std::fs::write(
        &eve_jsonl,
        "{\"event_type\":\"alert\",\"src_ip\":\"10.0.0.5\",\"dest_ip\":\"198.51.100.42\",\"dest_port\":80,\"alert\":{\"signature\":\"CLI EVE Test Alert\",\"severity\":2}}\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args([
            "ioc",
            pcap.to_str().unwrap(),
            "--rules",
            csv_rules.to_str().unwrap(),
            sigma_yaml.to_str().unwrap(),
            eve_jsonl.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run ioc cli");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(val["total_ioc_entries"], 1);
    assert_eq!(val["total_sigma_rules"], 1);
    assert_eq!(val["total_eve_alerts"], 1);
    assert!(val["total_matches"].as_u64().unwrap() >= 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_handoff_exports_bundle_and_refuses_capture_tree() {
    let cap_dir = tmp_dir("handoff_cap");
    let pcap = cap_dir.join("sample.pcap");
    let body = b"benign-artifact-bytes-123";
    let sha = hex::encode(Sha256::digest(body));
    let req = b"GET /dl/item.exe HTTP/1.1\r\nHost: dl.example.test\r\n\r\n";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"item.exe\"\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    write_http_pcap(&pcap, [203, 0, 113, 10], req, resp.as_bytes());

    // Refuse inside capture directory tree.
    let bad_out = Command::new(bin())
        .args([
            "handoff",
            pcap.to_str().unwrap(),
            "-o",
            cap_dir.join("nested").to_str().unwrap(),
        ])
        .output()
        .expect("run handoff inside capture dir");
    assert!(!bad_out.status.success());

    let out_parent = tmp_dir("handoff_out");
    let out_dir = out_parent.join("bundle");
    let ok_out = Command::new(bin())
        .args([
            "handoff",
            pcap.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--redact",
            "--json",
        ])
        .output()
        .expect("run handoff");
    assert!(
        ok_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("handoff json");
    assert_eq!(rep["redacted"], true);
    assert_eq!(rep["exported_artifacts"], 1);
    assert!(
        out_dir
            .join("artifacts")
            .join(format!("{sha}.bin"))
            .is_file()
    );
    assert!(out_dir.join("handoff_manifest.json").is_file());
    assert!(out_dir.join("storyline.md").is_file());
    assert!(out_dir.join("SHA256SUMS.txt").is_file());

    let _ = std::fs::remove_dir_all(&cap_dir);
    let _ = std::fs::remove_dir_all(&out_parent);
}

#[test]
fn cli_triage_dir_ranks_and_writes_outside_scan_dir() {
    let scan_dir = tmp_dir("triage_scan");
    let clean = scan_dir.join("clean.pcap");
    let alerted = scan_dir.join("alerted.pcap");
    write_http_pcap(
        &clean,
        [192, 0, 2, 1],
        b"GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    write_http_pcap(
        &alerted,
        [198, 51, 100, 77],
        b"GET /beacon HTTP/1.1\r\nHost: bad.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let rules_dir = tmp_dir("triage_rules");
    let rules = rules_dir.join("ioc.csv");
    std::fs::write(&rules, "ip,severity,label\n198.51.100.77,high,BadHost\n").unwrap();

    // Writing inside scanned dir must fail fast before scanning.
    let bad = Command::new(bin())
        .args([
            "triage-dir",
            scan_dir.to_str().unwrap(),
            "--rules",
            rules_dir
                .join("nonexistent_should_not_be_loaded.csv")
                .to_str()
                .unwrap(),
            "-o",
            scan_dir.join("rep.json").to_str().unwrap(),
        ])
        .output()
        .expect("run triage-dir bad out");
    assert!(!bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_stderr.contains("安全拒绝"),
        "expected output path rejection before loading rules/scanning, got: {bad_stderr}"
    );

    let out_dir = tmp_dir("triage_out");
    let out_file = out_dir.join("report.json");
    let ok = Command::new(bin())
        .args([
            "triage-dir",
            scan_dir.to_str().unwrap(),
            "--rules",
            rules.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            out_file.to_str().unwrap(),
        ])
        .output()
        .expect("run triage-dir");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let txt = std::fs::read_to_string(&out_file).unwrap();
    let rep: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(rep["files_analyzed"], 2);
    assert_eq!(rep["entries"][0]["relative_path"], "alerted.pcap");
    assert!(
        rep["entries"][0]["risk_score"].as_u64().unwrap()
            > rep["entries"][1]["risk_score"].as_u64().unwrap()
    );

    let _ = std::fs::remove_dir_all(&scan_dir);
    let _ = std::fs::remove_dir_all(&rules_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}
