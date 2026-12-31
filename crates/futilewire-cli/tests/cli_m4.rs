#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

fn b64_encode(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 63) as usize] as char);
        out.push(alphabet[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((n >> 6) & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(n & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn b64_std(s: &str) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b64_encode(s.as_bytes(), STD, true)
}

fn b64_url_no_pad(s: &str) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    b64_encode(s.as_bytes(), URL, false)
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_m4_{tag}_{}_{}",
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

fn write_pcap(path: &std::path::Path, frames: &[Vec<u8>]) {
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
    std::fs::write(path, buf).expect("write pcap");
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
    let total_len = (40 + payload.len()) as u16;
    f.extend_from_slice(&[0x45, 0x00]);
    f.extend_from_slice(&total_len.to_be_bytes());
    f.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&0u32.to_be_bytes());
    f.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

#[test]
fn cli_auth_json_redacts_passwords_and_jwt_tokens() {
    let tmp = TempDir::new("auth");
    let pcap = tmp.0.join("auth.pcap");

    let secret_pw = "CliTestSuperSecretPw_7744";
    let basic_b64 = b64_std(&format!("alice:{secret_pw}"));
    let jwt_h = b64_url_no_pad(r#"{"alg":"RS256","typ":"JWT"}"#);
    let jwt_p = b64_url_no_pad(r#"{"sub":"charlie","iss":"auth.example.test","exp":1899999999}"#);
    let jwt_sig = "FakeSignatureShouldNeverAppearInCliJson";
    let jwt_tok = format!("{jwt_h}.{jwt_p}.{jwt_sig}");

    let req1 = format!(
        "GET /admin HTTP/1.1\r\nHost: srv.local\r\nAuthorization: Basic {basic_b64}\r\n\r\n"
    );
    let resp1 = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
    let req2 =
        format!("GET /api HTTP/1.1\r\nHost: srv.local\r\nAuthorization: Bearer {jwt_tok}\r\n\r\n");
    let resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    let frames = vec![
        eth_ipv4_tcp([10, 0, 0, 5], [10, 0, 0, 20], 50100, 80, 1, req1.as_bytes()),
        eth_ipv4_tcp(
            [10, 0, 0, 20],
            [10, 0, 0, 5],
            80,
            50100,
            1,
            resp1.as_bytes(),
        ),
        eth_ipv4_tcp([10, 0, 0, 5], [10, 0, 0, 20], 50101, 80, 1, req2.as_bytes()),
        eth_ipv4_tcp(
            [10, 0, 0, 20],
            [10, 0, 0, 5],
            80,
            50101,
            1,
            resp2.as_bytes(),
        ),
        // FTP plaintext login (must discard password)
        eth_ipv4_tcp(
            [10, 0, 0, 5],
            [10, 0, 0, 21],
            50102,
            21,
            1,
            b"USER ftpuser\r\n",
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 5],
            [10, 0, 0, 21],
            50102,
            21,
            15,
            b"PASS FtpCliSecretPw_3311\r\n",
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 21],
            [10, 0, 0, 5],
            21,
            50102,
            1,
            b"530 Login incorrect\r\n",
        ),
    ];
    write_pcap(&pcap, &frames);

    let out = Command::new(cli_bin())
        .args(["auth", pcap.to_str().unwrap(), "--json"])
        .output()
        .expect("run auth cli");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    for forbidden in [
        secret_pw,
        &basic_b64,
        jwt_sig,
        &jwt_tok,
        "FtpCliSecretPw_3311",
    ] {
        assert!(!stdout.contains(forbidden), "leaked secret: {forbidden}");
    }
    let val: Value = serde_json::from_str(&stdout).expect("valid json");
    let events = val["report"]["events"].as_array().expect("events array");
    assert_eq!(events.len(), 3);
    assert!(events.iter().any(|e| e["username"] == "alice"));
    assert!(
        events
            .iter()
            .any(|e| e["username"] == "charlie" && e["jwt_claims"]["alg"] == "RS256")
    );
    assert!(
        events
            .iter()
            .any(|e| e["protocol"] == "FTP" && e["username"] == "ftpuser")
    );
}

#[test]
fn cli_lan_json_detects_arp_and_icmp_redirect() {
    let tmp = TempDir::new("lan");
    let pcap = tmp.0.join("lan.pcap");

    let mk_arp = |smac: [u8; 6], sip: [u8; 4]| {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&smac);
        f.extend_from_slice(&0x0806u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[6, 4, 0, 2]);
        f.extend_from_slice(&smac);
        f.extend_from_slice(&sip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&[10, 0, 0, 5]);
        f
    };

    let mut icmp = vec![5u8, 1, 0, 0, 10, 0, 0, 250];
    let mut inner_ip = vec![0u8; 20];
    inner_ip[0] = 0x45;
    inner_ip[16..20].copy_from_slice(&[93, 184, 216, 34]);
    icmp.extend_from_slice(&inner_ip);
    let ip_len = (20 + icmp.len()) as u16;
    let mut icmp_frame = Vec::new();
    icmp_frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    icmp_frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    icmp_frame.extend_from_slice(&0x0800u16.to_be_bytes());
    icmp_frame.extend_from_slice(&[0x45, 0]);
    icmp_frame.extend_from_slice(&ip_len.to_be_bytes());
    icmp_frame.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]);
    icmp_frame.extend_from_slice(&[10, 0, 0, 1]);
    icmp_frame.extend_from_slice(&[10, 0, 0, 5]);
    icmp_frame.extend_from_slice(&icmp);

    let frames = vec![
        mk_arp([0x02, 0, 0, 0, 0, 1], [10, 0, 0, 1]),
        mk_arp([0x02, 0, 0, 0, 0, 9], [10, 0, 0, 1]),
        icmp_frame,
    ];
    write_pcap(&pcap, &frames);

    let out = Command::new(cli_bin())
        .args(["lan", pcap.to_str().unwrap(), "--json"])
        .output()
        .expect("run lan cli");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(val["report"]["arp_spoof_count"], 1);
    assert_eq!(val["report"]["arp_anomalies"][0]["is_gateway_hint"], true);
    assert_eq!(val["report"]["icmp_redirects"].as_array().unwrap().len(), 1);
}
