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
            "futilewire_cli_ws_m3_{tag}_{}_{}",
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

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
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

fn write_pcap(path: &PathBuf, frames: &[Vec<u8>]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    for (i, frame) in frames.iter().enumerate() {
        buf.extend_from_slice(&(1700000000u32 + i as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(frame);
    }
    std::fs::write(path, buf).expect("write pcap");
}

#[test]
fn cli_webshell_key_file_and_auto_keys_flags() {
    let tmp = TempDir::new("flags");
    let key16 = b"M3CustomKey12345";
    let plaintext = b"assert|getbasicsinfo synthetic_cli_m3_ok";
    let xored: Vec<u8> = plaintext
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key16[(i + 1) & 15])
        .collect();
    let body = b64_encode(&xored);
    let http_req = format!(
        "POST /synthetic.php HTTP/1.1\r\nHost: 10.0.0.2\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let http_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    let pcap_path = tmp.0.join("synth.pcap");
    write_pcap(
        &pcap_path,
        &[
            eth_ipv4_tcp(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50000,
                80,
                1,
                http_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                50000,
                1,
                http_resp.as_bytes(),
            ),
        ],
    );

    let key_file = tmp.0.join("keys.txt");
    std::fs::write(
        &key_file,
        "# synthetic dictionary\r\nM3CustomKey12345\r\nM3CustomKey12345\r\n",
    )
    .expect("write key file");

    let bin = env!("CARGO_BIN_EXE_futilewire-cli");

    // 1. Without --key-file and with --no-defaults, custom key is not matched.
    let out_none = Command::new(bin)
        .args(["webshell"])
        .arg(&pcap_path)
        .args(["--no-defaults", "--json"])
        .output()
        .expect("run cli without key file");
    assert!(out_none.status.success());
    let json_none: Value = serde_json::from_slice(&out_none.stdout).expect("json");
    assert_eq!(json_none["key_file_count"], 0);
    let ws_none = json_none["webshells"].as_array().unwrap();
    assert!(
        ws_none.iter().all(|w| !w["decrypted_request"]
            .as_str()
            .unwrap_or("")
            .contains("synthetic_cli_m3_ok")),
        "should not decrypt without key file: {json_none}"
    );

    // 2. With --key-file and --no-defaults, payload decrypts cleanly.
    let out_kf = Command::new(bin)
        .args(["webshell"])
        .arg(&pcap_path)
        .args(["--key-file"])
        .arg(&key_file)
        .args(["--no-defaults", "--auto-keys", "--json"])
        .output()
        .expect("run cli with key file");
    assert!(
        out_kf.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_kf.stderr)
    );
    let json_kf: Value = serde_json::from_slice(&out_kf.stdout).expect("json");
    assert_eq!(json_kf["key_file_count"], 1);
    assert!(json_kf.get("auto_keys_count").is_some());
    let ws_kf = json_kf["webshells"].as_array().unwrap();
    assert!(
        ws_kf.iter().any(|w| w["decrypted_request"]
            .as_str()
            .unwrap_or("")
            .contains("synthetic_cli_m3_ok")),
        "expected decrypted payload via --key-file: {json_kf}"
    );

    // 3. Missing --key-file fails cleanly with non-zero exit code.
    let out_bad = Command::new(bin)
        .args(["webshell"])
        .arg(&pcap_path)
        .args(["--key-file"])
        .arg(tmp.0.join("does_not_exist.txt"))
        .output()
        .expect("run cli with missing key file");
    assert!(!out_bad.status.success());
}
