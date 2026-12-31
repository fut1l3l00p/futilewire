#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_evidence_{tag}_{}_{}",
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

fn eth_ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 20 + payload.len()) as u16;
    f.push(0x45);
    f.push(0);
    f.extend_from_slice(&total_len.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x4000u16.to_be_bytes());
    f.push(64);
    f.push(6);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&0u32.to_be_bytes());
    f.push(0x50);
    f.push(0x18);
    f.extend_from_slice(&0xffffu16.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

fn build_pcapng_with_dsb(packets: &[(u64, Vec<u8>)], dsb_secret: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // SHB
    out.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    // IDB 0
    let idb_len = 20u32;
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // Ethernet
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    // DSB
    let spad = (4 - (dsb_secret.len() % 4)) % 4;
    let dsb_len = (12 + 8 + dsb_secret.len() + spad) as u32;
    out.extend_from_slice(&10u32.to_le_bytes());
    out.extend_from_slice(&dsb_len.to_le_bytes());
    out.extend_from_slice(&0x544c_534bu32.to_le_bytes());
    out.extend_from_slice(&(dsb_secret.len() as u32).to_le_bytes());
    out.extend_from_slice(dsb_secret);
    out.resize(out.len() + spad, 0);
    out.extend_from_slice(&dsb_len.to_le_bytes());
    // EPBs
    for (ts_us, data) in packets {
        let ppad = (4 - (data.len() % 4)) % 4;
        let epb_len = (12 + 20 + data.len() + ppad) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&epb_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((*ts_us >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&(*ts_us as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out.resize(out.len() + ppad, 0);
        out.extend_from_slice(&epb_len.to_le_bytes());
    }
    out
}

#[test]
fn export_pcap_filter_ranges_dsb_omission_and_guards() {
    let cap_dir = TempDir::new("exp_src");
    let out_dir = TempDir::new("exp_out");
    let cap_path = cap_dir.0.join("attack_with_dsb.pcapng");
    let dsb_secret = b"CLIENT_RANDOM 0011223344556677 aabbccddeeff0011";

    let http_req = b"GET /search?id=1%20UNION%20SELECT%201,2&password=pw_top_secret HTTP/1.1\r\nHost: victim.example.org\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigvalue\r\n\r\n";
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let other_tcp = b"hello-other";
    let packets = vec![
        (
            1_700_000_000_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 10],
                [203, 0, 113, 20],
                50001,
                80,
                1,
                http_req,
            ),
        ),
        (
            1_700_000_001_000_000,
            eth_ipv4_tcp(
                [203, 0, 113, 20],
                [198, 51, 100, 10],
                80,
                50001,
                1,
                http_resp,
            ),
        ),
        (
            1_700_000_002_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 30],
                [203, 0, 113, 40],
                50002,
                9000,
                1,
                other_tcp,
            ),
        ),
    ];
    std::fs::write(&cap_path, build_pcapng_with_dsb(&packets, dsb_secret)).unwrap();

    // 1. Export by filter (--json)
    let sub_path = out_dir.0.join("http_only.pcapng");
    let out = Command::new(cli_bin())
        .args([
            "export-pcap",
            cap_path.to_str().unwrap(),
            "-o",
            sub_path.to_str().unwrap(),
            "--filter",
            "tcp.port == 80",
            "--json",
        ])
        .output()
        .expect("run export-pcap");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    assert_eq!(rep["written_packets"], 2);
    assert_eq!(rep["dsb_omitted"], true);
    let sub_bytes = std::fs::read(&sub_path).unwrap();
    assert!(!sub_bytes.windows(dsb_secret.len()).any(|w| w == dsb_secret));

    // 2. Export by frames + limit
    let sub_frames = out_dir.0.join("frames.pcapng");
    let out2 = Command::new(cli_bin())
        .args([
            "export-pcap",
            cap_path.to_str().unwrap(),
            "-o",
            sub_frames.to_str().unwrap(),
            "--frames",
            "1,3",
            "--limit",
            "1",
            "--json",
        ])
        .output()
        .expect("run export-pcap --frames");
    assert!(out2.status.success());
    let rep2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(rep2["written_packets"], 1);
    assert_eq!(rep2["skipped_packets"], 1);

    // 3. Refuse invalid/huge frame range
    let bad = Command::new(cli_bin())
        .args([
            "export-pcap",
            cap_path.to_str().unwrap(),
            "-o",
            out_dir.0.join("bad.pcapng").to_str().unwrap(),
            "--frames",
            "1-999999999",
        ])
        .output()
        .expect("run bad range");
    assert!(!bad.status.success());

    // 4. Refuse overwrite
    let overwrite = Command::new(cli_bin())
        .args([
            "export-pcap",
            cap_path.to_str().unwrap(),
            "-o",
            sub_path.to_str().unwrap(),
            "--frames",
            "1",
        ])
        .output()
        .expect("run overwrite");
    assert!(!overwrite.status.success());

    // 5. Refuse capture directory tree
    let inside = cap_dir.0.join("inside.pcapng");
    let capdir_res = Command::new(cli_bin())
        .args([
            "export-pcap",
            cap_path.to_str().unwrap(),
            "-o",
            inside.to_str().unwrap(),
            "--frames",
            "1",
        ])
        .output()
        .expect("run inside capture dir");
    assert!(!capdir_res.status.success());
    assert!(!inside.exists());
}

#[test]
fn evidence_redact_and_storyline_attack_mappings() {
    let cap_dir = TempDir::new("ev_src");
    let out_parent = TempDir::new("ev_out");
    let cap_path = cap_dir.0.join("secret_case_alice.pcapng");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig_do_not_leak";
    let http_req = format!(
        "GET /item?id=1%20UNION%20SELECT%201,2&password=mysecretpass&q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.example.org\r\nAuthorization: Bearer {jwt}\r\nCookie: sid=cookie_secret_42\r\n\r\n"
    );
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let packets = vec![
        (
            1_700_000_000_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 11],
                [203, 0, 113, 22],
                51234,
                80,
                1,
                http_req.as_bytes(),
            ),
        ),
        (
            1_700_000_001_000_000,
            eth_ipv4_tcp(
                [203, 0, 113, 22],
                [198, 51, 100, 11],
                80,
                51234,
                1,
                http_resp,
            ),
        ),
    ];
    std::fs::write(
        &cap_path,
        build_pcapng_with_dsb(&packets, b"TLS_SECRET_ROW"),
    )
    .unwrap();

    // Storyline JSON contains ATT&CK mapping for SQLi (TA0001 / T1190)
    let sl_out = Command::new(cli_bin())
        .args(["storyline", cap_path.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run storyline json");
    assert!(sl_out.status.success());
    let sl_json: Value = serde_json::from_slice(&sl_out.stdout).unwrap();
    let events = sl_json["events"].as_array().expect("events array");
    assert!(
        events.iter().any(|ev| {
            ev["attack_mappings"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|m| m["tactic_id"] == "TA0001" && m["technique_id"] == "T1190")
            })
        }),
        "expected TA0001/T1190 in storyline JSON: {sl_json}"
    );

    // Storyline Markdown includes ATT&CK tag
    let sl_md = Command::new(cli_bin())
        .args(["storyline", cap_path.to_str().unwrap(), "--format", "md"])
        .output()
        .expect("run storyline md");
    assert!(sl_md.status.success());
    let md_txt = String::from_utf8_lossy(&sl_md.stdout);
    assert!(md_txt.contains("TA0001/T1190"), "md={md_txt}");

    // Evidence bundle with --redact
    let bundle_dir = out_parent.0.join("bundle_redacted");
    let ev_out = Command::new(cli_bin())
        .args([
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            bundle_dir.to_str().unwrap(),
            "--redact",
            "--json",
        ])
        .output()
        .expect("run evidence --redact");
    assert!(
        ev_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ev_out.stderr)
    );

    let sums = std::fs::read_to_string(bundle_dir.join("SHA256SUMS.txt")).unwrap();
    let mut lines = 0usize;
    for line in sums.lines() {
        let (expected, fname) = line.split_once("  ").unwrap();
        let data = std::fs::read(bundle_dir.join(fname)).unwrap();
        let actual = hex::encode(Sha256::digest(&data));
        assert_eq!(actual, expected, "checksum mismatch for {fname}");
        lines += 1;
    }
    assert_eq!(lines, 5);

    let html = std::fs::read_to_string(bundle_dir.join("report.html")).unwrap();
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("href=\"http"));

    for fname in [
        "report.html",
        "report.json",
        "report.md",
        "alerts.csv",
        "storyline.csv",
    ] {
        let content = std::fs::read_to_string(bundle_dir.join(fname)).unwrap();
        for forbidden in [
            "198.51.100.11",
            "203.0.113.22",
            "target.example.org",
            "mysecretpass",
            "cookie_secret_42",
            "secret_case_alice.pcapng",
            jwt,
        ] {
            assert!(
                !content.contains(forbidden),
                "leaked `{forbidden}` in {fname}"
            );
        }
        assert!(content.contains("TA0001"), "missing TA0001 in {fname}");
        assert!(content.contains("T1190"), "missing T1190 in {fname}");
    }

    // Refuse existing directory & capture directory tree
    let dup = Command::new(cli_bin())
        .args([
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            bundle_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run duplicate evidence");
    assert!(!dup.status.success());

    let inside = cap_dir.0.join("ev_inside");
    let inside_res = Command::new(cli_bin())
        .args([
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            inside.to_str().unwrap(),
        ])
        .output()
        .expect("run inside capture dir");
    assert!(!inside_res.status.success());
    assert!(!inside.exists());
}

#[test]
fn evidence_filter_warns_stderr_and_fails_closed_without_tshark() {
    let cap_dir = TempDir::new("ev_flt_src");
    let out_parent = TempDir::new("ev_flt_out");
    let cap_path = cap_dir.0.join("filter_case.pcapng");
    let packets = vec![
        (
            1_700_000_000_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 1],
                [203, 0, 113, 2],
                40001,
                80,
                1,
                b"GET / HTTP/1.1\r\n\r\n",
            ),
        ),
        (
            1_700_000_001_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 3],
                [203, 0, 113, 4],
                40002,
                9000,
                1,
                b"other",
            ),
        ),
    ];
    std::fs::write(&cap_path, build_pcapng_with_dsb(&packets, b"")).unwrap();

    // 1. Native filter succeeds, emits stderr warning, records matched_packets in report.json.
    let bundle_dir = out_parent.0.join("bundle_filtered");
    let ok = Command::new(cli_bin())
        .args([
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            bundle_dir.to_str().unwrap(),
            "--filter",
            "tcp.port == 80",
            "--json",
        ])
        .output()
        .expect("run evidence --filter");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stderr = String::from_utf8_lossy(&ok.stderr);
    assert!(
        stderr.contains("matched_packets"),
        "expected matched_packets warning on stderr, got: {stderr}"
    );
    let report_json: Value =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(report_json["matched_packets"], 1);
    assert_eq!(report_json["filter_expr"], "tcp.port == 80");
    assert_eq!(
        report_json["filter_scope"],
        "derived_matched_frames_and_streams"
    );

    // 2. tshark-only filter fails closed when tshark is unavailable.
    let missing_tshark = out_parent.0.join("no_such_tshark_bin");
    let fail_dir = out_parent.0.join("bundle_tshark_fail");
    let fail = Command::new(cli_bin())
        .args([
            "--tshark",
            missing_tshark.to_str().unwrap(),
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            fail_dir.to_str().unwrap(),
            "--filter",
            "smb2.filename == \"x\"",
        ])
        .output()
        .expect("run evidence --filter requiring tshark");
    assert!(
        !fail.status.success(),
        "expected fail-closed error when tshark is unavailable"
    );
    assert!(!fail_dir.exists());
}
