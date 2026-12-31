#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_test_{}_{}_{}",
            std::process::id(),
            tag,
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_btsnoop_h4(path: &std::path::Path, pkts: &[Vec<u8>]) {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"btsnoop\0");
    raw.extend_from_slice(&1u32.to_be_bytes());
    raw.extend_from_slice(&1002u32.to_be_bytes()); // H4
    let ts_base = 0x00dc_ddb3_0f2f_8000i64;
    for (i, p) in pkts.iter().enumerate() {
        raw.extend_from_slice(&(p.len() as u32).to_be_bytes());
        raw.extend_from_slice(&(p.len() as u32).to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&(ts_base + i as i64 * 1000).to_be_bytes());
        raw.extend_from_slice(p);
    }
    std::fs::write(path, raw).expect("write btsnoop");
}

fn write_wifi_beacon_pcap(path: &std::path::Path) {
    let mut out = Vec::new();
    // Classic PCAP LE header, linktype 105 (IEEE 802.11)
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&105u32.to_le_bytes());

    let mut beacon = Vec::new();
    beacon.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // fc: beacon
    beacon.extend_from_slice(&[0xff; 6]); // da
    beacon.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // sa
    beacon.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // bssid
    beacon.extend_from_slice(&[0x00, 0x00]); // seq
    beacon.extend_from_slice(&[0u8; 12]); // fixed params
    beacon.extend_from_slice(&[0x00, 4]); // SSID tag len 4
    beacon.extend_from_slice(b"test");

    out.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(beacon.len() as u32).to_le_bytes());
    out.extend_from_slice(&(beacon.len() as u32).to_le_bytes());
    out.extend_from_slice(&beacon);
    std::fs::write(path, out).expect("write wifi pcap");
}

#[test]
fn wireless_rejects_conflicting_flags_and_empty_wpa_pwd() {
    let cap_dir = TempDir::new("conflicts");
    let out_dir = TempDir::new("conflicts_out");
    let cap = cap_dir.0.join("bt.log");
    write_btsnoop_h4(&cap, &[vec![0x01, 0x03, 0x0c, 0x00]]);

    let cases: &[&[&str]] = &[
        &["--mode", "bt", "--export-hc22000"],
        &["--mode", "bt", "--wpa-pwd", "password123"],
        &["--mode", "wifi", "--extract-obex"],
        &["--mode", "wifi", "--tshark-enrich"],
        &["--mode", "wifi", "--wpa-pwd", "   "],
    ];

    for args in cases {
        let mut cmd = Command::new(cli_bin());
        cmd.arg("wireless").arg(&cap);
        for &a in *args {
            cmd.arg(a);
            if a == "--export-hc22000" {
                cmd.arg(out_dir.0.join("out.hc22000"));
            } else if a == "--extract-obex" {
                cmd.arg(out_dir.0.join("obex"));
            }
        }
        let status = cmd.status().expect("run cli");
        assert!(!status.success(), "expected failure for args={args:?}");
    }
}

#[test]
fn wireless_skips_empty_hc22000_and_reports_1based_frame_number() {
    let cap_dir = TempDir::new("hc_empty");
    let out_dir = TempDir::new("hc_empty_out");
    let cap = cap_dir.0.join("wifi.pcap");
    write_wifi_beacon_pcap(&cap);
    let hc_out = out_dir.0.join("empty.hc22000");

    let output = Command::new(cli_bin())
        .args(["wireless"])
        .arg(&cap)
        .args(["--mode", "wifi", "--export-hc22000"])
        .arg(&hc_out)
        .arg("--json")
        .output()
        .expect("run wireless");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !hc_out.exists(),
        "empty hc22000 file must not be created when no hash exists"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse wireless json");
    assert!(parsed["exported_hc22000"].is_null());
    assert_eq!(parsed["wifi"]["aps"][0]["first_packet"], 1);
}

#[test]
fn wireless_refuses_writing_inside_capture_directory() {
    let cap_dir = TempDir::new("iso");
    let cap = cap_dir.0.join("wifi.pcap");
    write_wifi_beacon_pcap(&cap);
    let bad_out = cap_dir.0.join("inside.hc22000");

    let status = Command::new(cli_bin())
        .arg("wireless")
        .arg(&cap)
        .args(["--mode", "wifi", "--export-hc22000"])
        .arg(&bad_out)
        .status()
        .expect("run wireless");
    assert!(!status.success());
    assert!(!bad_out.exists());
}

#[test]
fn cli_rejects_empty_chain_full_with_out_and_skips_empty_obex_dir() {
    let cap_dir = TempDir::new("ds31");
    let out_dir = TempDir::new("ds31_out");
    let cap = cap_dir.0.join("bt.log");
    write_btsnoop_h4(&cap, &[vec![0x01, 0x03, 0x0c, 0x00]]);

    let empty_chain = Command::new(cli_bin())
        .args(["decode", "abc", "--chain", " , "])
        .status()
        .expect("run decode");
    assert!(!empty_chain.success());

    let full_and_out = Command::new(cli_bin())
        .args(["ctf"])
        .arg(&cap)
        .args(["--mode", "icmp", "--full", "-o"])
        .arg(out_dir.0.join("icmp.bin"))
        .status()
        .expect("run ctf");
    assert!(!full_and_out.success());

    let obex_dir = out_dir.0.join("no_obex_here");
    let ok = Command::new(cli_bin())
        .args(["wireless"])
        .arg(&cap)
        .args(["--mode", "bt", "--extract-obex"])
        .arg(&obex_dir)
        .status()
        .expect("run wireless");
    assert!(ok.success());
    assert!(
        !obex_dir.exists(),
        "must not create empty OBEX output directory"
    );
}

#[test]
fn cli_storyline_and_extract_json_work_and_block_overwrite() {
    let cap_dir = TempDir::new("story_ext");
    let out_dir = TempDir::new("story_ext_out");
    let cap = cap_dir.0.join("wifi.pcap");
    write_wifi_beacon_pcap(&cap);

    let sl_out = out_dir.0.join("storyline.md");
    let ok = Command::new(cli_bin())
        .args(["storyline"])
        .arg(&cap)
        .args(["--format", "md", "-o"])
        .arg(&sl_out)
        .status()
        .expect("run storyline");
    assert!(ok.success());
    assert!(sl_out.is_file());

    let overwrite = Command::new(cli_bin())
        .args(["storyline"])
        .arg(&cap)
        .args(["--format", "md", "-o"])
        .arg(&sl_out)
        .status()
        .expect("run storyline overwrite");
    assert!(
        !overwrite.success(),
        "must refuse overwriting existing file"
    );

    let ext_out = out_dir.0.join("ext");
    let output = Command::new(cli_bin())
        .args(["extract"])
        .arg(&cap)
        .args(["-o"])
        .arg(&ext_out)
        .arg("--json")
        .output()
        .expect("run extract");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse extract json");
    assert!(parsed.get("artifacts").is_some() || parsed.is_array());
}
