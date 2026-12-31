#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_tls_{tag}_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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

fn build_client_hello(sni: &str, alpn: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // GREASE extension
    exts.extend_from_slice(&0x2a2au16.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    // SNI
    let mut sni_list = Vec::new();
    sni_list.push(0u8);
    sni_list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni.as_bytes());
    let mut sni_data = Vec::new();
    sni_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(&sni_list);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_data);
    // ALPN
    let mut alpn_list = Vec::new();
    alpn_list.push(alpn.len() as u8);
    alpn_list.extend_from_slice(alpn.as_bytes());
    let mut alpn_data = Vec::new();
    alpn_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    alpn_data.extend_from_slice(&alpn_list);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_data);
    // supported_groups (GREASE + x25519)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&0x1a1au16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    // ec_point_formats
    exts.extend_from_slice(&0x000bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&[1, 0]);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&0x0a0au16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    let l = body.len();
    hs.push(((l >> 16) & 0xff) as u8);
    hs.push(((l >> 8) & 0xff) as u8);
    hs.push((l & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_server_hello() -> Vec<u8> {
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x4a4au16.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x02];
    let l = body.len();
    hs.push(((l >> 16) & 0xff) as u8);
    hs.push(((l >> 8) & 0xff) as u8);
    hs.push((l & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn pcapng_shb() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
    b.extend_from_slice(&28u32.to_le_bytes());
    b.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&u64::MAX.to_le_bytes());
    b.extend_from_slice(&28u32.to_le_bytes());
    b
}

fn pcapng_idb() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&20u32.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&65535u32.to_le_bytes());
    b.extend_from_slice(&20u32.to_le_bytes());
    b
}

fn pcapng_epb(ts_us: u64, data: &[u8]) -> Vec<u8> {
    let pad = (4 - (data.len() % 4)) % 4;
    let body_len = 20 + data.len() + pad;
    let total_len = (body_len + 12) as u32;
    let mut b = Vec::new();
    b.extend_from_slice(&6u32.to_le_bytes());
    b.extend_from_slice(&total_len.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
    b.extend_from_slice(&((ts_us & 0xffff_ffff) as u32).to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(data);
    b.resize(b.len() + pad, 0);
    b.extend_from_slice(&total_len.to_le_bytes());
    b
}

fn pcapng_dsb(secret_type: u32, data: &[u8]) -> Vec<u8> {
    let pad = (4 - (data.len() % 4)) % 4;
    let body_len = 8 + data.len() + pad;
    let total_len = (body_len + 12) as u32;
    let mut b = Vec::new();
    b.extend_from_slice(&10u32.to_le_bytes());
    b.extend_from_slice(&total_len.to_le_bytes());
    b.extend_from_slice(&secret_type.to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(data);
    b.resize(b.len() + pad, 0);
    b.extend_from_slice(&total_len.to_le_bytes());
    b
}

fn build_synthetic_tls_pcapng() -> Vec<u8> {
    let ch_frame = eth_ipv4_tcp(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        51234,
        443,
        1,
        &build_client_hello("demo.example.test", "h2"),
    );
    let sh_frame = eth_ipv4_tcp(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        443,
        51234,
        1,
        &build_server_hello(),
    );
    let mut ng = Vec::new();
    ng.extend_from_slice(&pcapng_shb());
    ng.extend_from_slice(&pcapng_idb());
    ng.extend_from_slice(&pcapng_dsb(
        0x544c_534b,
        b"CLIENT_RANDOM 00112233445566778899 SECRET_MARKER_NEVER_PRINT\n",
    ));
    ng.extend_from_slice(&pcapng_dsb(0x5747_4b4c, b"non-tls-secret"));
    ng.extend_from_slice(&pcapng_epb(1_700_000_000_000_000, &ch_frame));
    ng.extend_from_slice(&pcapng_epb(1_700_000_000_001_000, &sh_frame));
    ng
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

#[test]
fn cli_tls_json_reports_ja3_ja3s_dsb_without_leaking_secrets() {
    let tmp = TempDir::new("json");
    let cap_dir = tmp.0.join("cap");
    std::fs::create_dir_all(&cap_dir).expect("create cap dir");
    let pcap = cap_dir.join("synthetic_tls.pcapng");
    std::fs::write(&pcap, build_synthetic_tls_pcapng()).expect("write pcapng");

    let out = Command::new(cli_bin())
        .args(["tls", pcap.to_str().unwrap(), "--json"])
        .output()
        .expect("run futilewire-cli tls");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("SECRET_MARKER_NEVER_PRINT"),
        "DSB secret must never appear in CLI output"
    );
    let v: Value = serde_json::from_str(&stdout).expect("parse json");
    let summary = &v["summary"];
    assert_eq!(summary["tls_packets"], 2);
    assert_eq!(summary["client_hello_count"], 1);
    assert_eq!(summary["server_hello_count"], 1);
    assert_eq!(summary["pcapng_dsb_count"], 2);
    assert_eq!(summary["tls_dsb_count"], 1);
    assert_eq!(
        summary["ja3_top"][0]["sample_raw"],
        "771,4865,0-16-10-11,29,0"
    );
    assert_eq!(summary["ja3s_top"][0]["sample_raw"], "771,4865,43");
    assert_eq!(summary["sni_top"][0]["value"], "demo.example.test");
    assert_eq!(summary["alpn_top"][0]["value"], "h2");
}

#[test]
fn cli_tls_rejects_invalid_keylog_and_degrades_without_tshark() {
    let tmp = TempDir::new("degrade");
    let cap_dir = tmp.0.join("cap");
    let key_dir = tmp.0.join("keys");
    std::fs::create_dir_all(&cap_dir).expect("create cap dir");
    std::fs::create_dir_all(&key_dir).expect("create key dir");
    let pcap = cap_dir.join("synthetic_tls.pcapng");
    std::fs::write(&pcap, build_synthetic_tls_pcapng()).expect("write pcapng");

    // 1) Missing keylog -> non-zero exit
    let missing = key_dir.join("missing.log");
    let out = Command::new(cli_bin())
        .args([
            "tls",
            pcap.to_str().unwrap(),
            "--keylog",
            missing.to_str().unwrap(),
        ])
        .output()
        .expect("run missing keylog");
    assert!(!out.status.success(), "missing keylog must fail");

    // 2) Keylog inside capture directory tree -> non-zero exit
    let inside = cap_dir.join("inside.keylog");
    std::fs::write(&inside, b"CLIENT_RANDOM 00 11\n").expect("write inside keylog");
    let out = Command::new(cli_bin())
        .args([
            "tls",
            pcap.to_str().unwrap(),
            "--keylog",
            inside.to_str().unwrap(),
        ])
        .output()
        .expect("run inside keylog");
    assert!(!out.status.success(), "keylog inside capture dir must fail");

    // 3) Valid keylog + unavailable tshark -> exit 0 graceful degradation
    let valid_kl = key_dir.join("valid.keylog");
    std::fs::write(&valid_kl, b"CLIENT_RANDOM aa bb KEYLOG_SECRET_NEVER_ECHO\n")
        .expect("write valid keylog");
    let out = Command::new(cli_bin())
        .args([
            "--tshark",
            "definitely_missing_tshark_for_tls_test.exe",
            "tls",
            pcap.to_str().unwrap(),
            "--keylog",
            valid_kl.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run degraded tls");
    assert!(
        out.status.success(),
        "graceful degradation must exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("KEYLOG_SECRET_NEVER_ECHO"),
        "keylog contents must never appear in CLI output"
    );
    let v: Value = serde_json::from_str(&stdout).expect("parse degraded json");
    assert_eq!(v["tshark_decrypt"]["tshark_available"], false);
    // Keylog is validated but not staged into a temp dir when tshark is unavailable (H-04).
    assert_eq!(v["tshark_decrypt"]["used_keylog"], false);
    assert_eq!(v["summary"]["tls_dsb_count"], 1);
    assert!(!v["warnings"].as_array().unwrap().is_empty());
}
