#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_futilewire-cli")
}

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fw_v035_m1_{}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    // PCAP global header (little-endian, LINKTYPE_ETHERNET = 1)
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (i, frame) in frames.iter().enumerate() {
        out.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

fn eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 20 + payload.len());
    // Ethernet header
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    let total_len = (20 + 20 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(64);
    pkt.push(6); // TCP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    // TCP header
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(0x50); // header len 20
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 8 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 8 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x2222u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let udp_len = (8 + payload.len()) as u16;
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn ws_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(if fin { 0x80 | opcode } else { opcode });
    let mbit = if mask.is_some() { 0x80 } else { 0x00 };
    assert!(payload.len() <= 125);
    out.push(mbit | payload.len() as u8);
    if let Some(k) = mask {
        out.extend_from_slice(&k);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ k[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for lbl in name.split('.') {
        out.push(lbl.len() as u8);
        out.extend_from_slice(lbl.as_bytes());
    }
    out.push(0);
    out
}

fn dns_query(txid: u16, name: &str) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&txid.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    m.extend(dns_name(name));
    m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    m
}

fn dns_nxdomain(txid: u16, name: &str) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&txid.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    m.extend(dns_name(name));
    m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    m
}

fn dns_a_response(txid: u16, name: &str, ttl: u32, ips: &[[u8; 4]]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&txid.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
    m.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    m.extend(dns_name(name));
    m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    for ip in ips {
        m.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        m.extend_from_slice(ip);
    }
    m
}

#[test]
fn cli_websocket_reassembles_masked_fragmented_session() {
    let dir = temp_dir("ws");
    let pcap_path = dir.join("ws.pcap");

    let req = b"GET /stream HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
    let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: chat\r\n\r\n";

    let mut c2s = Vec::new();
    c2s.extend(ws_frame(false, 0x1, Some([1, 2, 3, 4]), b"hello "));
    c2s.extend(ws_frame(true, 0x9, Some([5, 6, 7, 8]), b"hb"));
    c2s.extend(ws_frame(true, 0x0, Some([9, 10, 11, 12]), b"world"));

    let mut s2c = Vec::new();
    s2c.extend(ws_frame(true, 0x1, None, b"ack-ok"));
    let mut close_body = 1000u16.to_be_bytes().to_vec();
    close_body.extend_from_slice(b"bye");
    s2c.extend(ws_frame(true, 0x8, None, &close_body));

    let frames = vec![
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 51000, 80, 1, 0x18, req),
        eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 51000, 1, 0x18, resp),
        eth_ipv4_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            51000,
            80,
            1 + req.len() as u32,
            0x18,
            &c2s,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            80,
            51000,
            1 + resp.len() as u32,
            0x18,
            &s2c,
        ),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();

    let out = Command::new(bin())
        .args(["websocket", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["sessions"].as_array().unwrap().len(), 1);
    let sess = &json["sessions"][0];
    assert_eq!(sess["uri"], "/stream");
    assert_eq!(sess["host"], "ws.example.test");
    assert_eq!(sess["subprotocol"], "chat");
    assert_eq!(sess["malformed_frames"], 0);
    let msgs = sess["messages"].as_array().unwrap();
    assert!(
        msgs.iter()
            .any(|m| m["text_preview"] == "hello world" && m["fragment_count"] == 2)
    );
    assert!(msgs.iter().any(|m| m["opcode"] == "Ping"));
    assert!(msgs.iter().any(|m| m["text_preview"] == "ack-ok"));
    assert!(
        msgs.iter()
            .any(|m| m["opcode"] == "Close" && m["close_code"] == 1000)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_mail_extracts_smtp_pop3_imap_and_redacts_credentials() {
    let dir = temp_dir("mail");
    let pcap_path = dir.join("mail.pcap");

    let dummy_secret_pw = "SYNTH_DUMMY_NEVER_STORE_42";
    let dummy_b64_pw = b64_encode(dummy_secret_pw.as_bytes());
    let subj = format!("=?UTF-8?B?{}?=", b64_encode("测试钓鱼告警".as_bytes()));

    let smtp_cmd_c2s = format!(
        "EHLO client.test\r\n\
         AUTH LOGIN\r\n\
         {}\r\n\
         {dummy_b64_pw}\r\n\
         MAIL FROM:<a@xn--test.example>\r\n\
         RCPT TO:<victim@corp.example>\r\n\
         DATA\r\n",
        b64_encode(b"user@test")
    );
    let smtp_body_c2s = format!(
        "From: \"sec@bank.example\" <spoof@xn--test.example>\r\n\
         Reply-To: drop@evil-reply.example\r\n\
         Return-Path: <bounce@other.example>\r\n\
         To: victim@corp.example\r\n\
         Subject: {subj}\r\n\
         Authentication-Results: mx.corp.example; spf=fail; dkim=fail; dmarc=fail\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"BND1\"\r\n\
         \r\n\
         --BND1\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         \r\n\
         <html><script>bad()</script><body><a href=\"http://198.51.100.9/check\">go</a></body></html>\r\n\
         --BND1\r\n\
         Content-Type: application/octet-stream; name=\"report.pdf.exe\"\r\n\
         Content-Disposition: attachment; filename=\"report.pdf.exe\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {}\r\n\
         --BND1--\r\n\
         .\r\n\
         QUIT\r\n",
        b64_encode(b"benign-attachment")
    );
    let smtp_s2c_greet = b"220 mx.corp.example ESMTP\r\n";
    let smtp_s2c_354 = b"250 OK\r\n354 End data\r\n";
    let smtp_s2c_done = b"250 Queued\r\n";

    let pop3_c2s = format!("USER alice\r\nPASS {dummy_secret_pw}\r\nRETR 1\r\nQUIT\r\n");
    let pop3_s2c = b"+OK POP3 ready\r\n+OK\r\n+OK\r\n+OK 60 octets\r\nFrom: pop@example.test\r\nSubject: pop-msg\r\n\r\nhello pop\r\n.\r\n";

    let imap_c2s = format!("a1 LOGIN alice {dummy_secret_pw}\r\na2 FETCH 1 BODY[]\r\n");
    let imap_body = b"From: imap@example.test\r\nSubject: imap-msg\r\n\r\nhello imap\r\n";
    let imap_s2c = format!(
        "* OK IMAP ready\r\na1 OK logged in\r\n* 1 FETCH (BODY[] {{{}}}\r\n",
        imap_body.len()
    );
    let mut imap_s2c_bytes = imap_s2c.into_bytes();
    imap_s2c_bytes.extend_from_slice(imap_body);
    imap_s2c_bytes.extend_from_slice(b")\r\na2 OK done\r\n");

    let frames = vec![
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            52001,
            1,
            0x18,
            smtp_s2c_greet,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            52001,
            25,
            1,
            0x18,
            smtp_cmd_c2s.as_bytes(),
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            52001,
            1 + smtp_s2c_greet.len() as u32,
            0x18,
            smtp_s2c_354,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            52001,
            25,
            1 + smtp_cmd_c2s.len() as u32,
            0x18,
            smtp_body_c2s.as_bytes(),
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            52001,
            1 + (smtp_s2c_greet.len() + smtp_s2c_354.len()) as u32,
            0x18,
            smtp_s2c_done,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 3],
            [10, 0, 0, 4],
            52002,
            110,
            1,
            0x18,
            pop3_c2s.as_bytes(),
        ),
        eth_ipv4_tcp([10, 0, 0, 4], [10, 0, 0, 3], 110, 52002, 1, 0x18, pop3_s2c),
        eth_ipv4_tcp(
            [10, 0, 0, 5],
            [10, 0, 0, 6],
            52003,
            143,
            1,
            0x18,
            imap_c2s.as_bytes(),
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 6],
            [10, 0, 0, 5],
            143,
            52003,
            1,
            0x18,
            &imap_s2c_bytes,
        ),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();

    let out = Command::new(bin())
        .args(["mail", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains(dummy_secret_pw));
    assert!(!stdout_str.contains(&dummy_b64_pw));

    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let msgs = json["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3);
    assert!(msgs.iter().any(|m| m["protocol"] == "SMTP"
        && m["subject"] == "测试钓鱼告警"
        && m["risk_level"] == "高危"));
    assert!(msgs.iter().any(|m| m["protocol"] == "POP3"));
    assert!(msgs.iter().any(|m| m["protocol"] == "IMAP"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_dns_detects_nxdomain_dga_doh_dot_and_fast_flux() {
    let dir = temp_dir("dns");
    let pcap_path = dir.join("dns.pcap");

    let mut frames = Vec::new();
    // 1. NXDOMAIN burst (12 distinct failed subdomains)
    for i in 0..12u16 {
        let q = format!("miss{i:02}.burst.example");
        frames.push(eth_ipv4_udp(
            [10, 0, 0, 10],
            [10, 0, 0, 53],
            40000 + i,
            53,
            &dns_query(i + 1, &q),
        ));
        frames.push(eth_ipv4_udp(
            [10, 0, 0, 53],
            [10, 0, 0, 10],
            53,
            40000 + i,
            &dns_nxdomain(i + 1, &q),
        ));
    }
    // 2. DGA query
    frames.push(eth_ipv4_udp(
        [10, 0, 0, 11],
        [10, 0, 0, 53],
        41000,
        53,
        &dns_query(200, "x9k7m2q8p4z6w3r1.biz"),
    ));
    // 3. Fast-Flux response (TTL=60, 6 distinct IPs)
    let flux_ips = [
        [198, 51, 100, 1],
        [198, 51, 100, 2],
        [198, 51, 100, 3],
        [203, 0, 113, 4],
        [203, 0, 113, 5],
        [192, 0, 2, 6],
    ];
    frames.push(eth_ipv4_udp(
        [10, 0, 0, 53],
        [10, 0, 0, 12],
        53,
        42000,
        &dns_a_response(300, "flux.example.test", 60, &flux_ips),
    ));
    // 4. DoT on TCP/853
    frames.push(eth_ipv4_tcp(
        [10, 0, 0, 13],
        [1, 1, 1, 1],
        53000,
        853,
        1,
        0x18,
        b"\x16\x03\x01\x00\x05hello",
    ));
    // 5. DoH via HTTP /dns-query
    frames.push(eth_ipv4_tcp(
        [10, 0, 0, 14],
        [10, 0, 0, 80],
        53001,
        80,
        1,
        0x18,
        b"GET /dns-query?dns=AAABAA HTTP/1.1\r\nHost: doh.local\r\nAccept: application/dns-message\r\n\r\n",
    ));

    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();

    let out = Command::new(bin())
        .args(["dns", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!json["nxdomain_bursts"].as_array().unwrap().is_empty());
    assert!(
        json["dga_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["domain"] == "x9k7m2q8p4z6w3r1.biz")
    );
    assert!(
        json["fast_flux_domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["domain"] == "flux.example.test")
    );
    let doh_dot = json["doh_dot_endpoints"].as_array().unwrap();
    assert!(doh_dot.iter().any(|e| e["kind"] == "DoT"));
    assert!(doh_dot.iter().any(|e| e["kind"] == "DoH"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_triage_noise_rules_suppress_benign_and_exempt_anomalous() {
    let dir = temp_dir("noise");
    let pcap_path = dir.join("noise.pcap");
    let rules_path = dir.join("rules.json");

    let benign_req = b"GET /static/app.js HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n";
    let benign_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: 10\r\n\r\nconsole(1)";
    let exempt_req = b"POST /static/upload.js HTTP/1.1\r\nHost: cdn.example.com\r\nContent-Length: 4\r\n\r\ntest";
    let exempt_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

    let frames = vec![
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 54000, 80, 1, 0x18, benign_req),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            80,
            54000,
            1,
            0x18,
            benign_resp,
        ),
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 54001, 80, 1, 0x18, exempt_req),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            80,
            54001,
            1,
            0x18,
            exempt_resp,
        ),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();
    std::fs::write(
        &rules_path,
        r#"{"domains":["cdn.example.com"],"cidrs":[],"url_prefixes":["/static/"],"ja3":[]}"#,
    )
    .unwrap();

    // Without --noise-rules: backward compatible (no noise_summary key).
    let base = Command::new(bin())
        .args(["triage", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(base.status.success());
    let base_json: Value = serde_json::from_slice(&base.stdout).unwrap();
    assert!(base_json.get("noise_summary").is_none());

    // With --noise-rules: benign GET suppressed, POST exempted!
    let out = Command::new(bin())
        .args([
            "triage",
            pcap_path.to_str().unwrap(),
            "--noise-rules",
            rules_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ns = &json["noise_summary"];
    assert_eq!(ns["http_total"], 2);
    assert_eq!(ns["http_suppressed"], 1);
    assert_eq!(ns["http_exempt"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_triage_noise_rules_exempts_whitelisted_get_with_sqli_or_lfi() {
    let dir = temp_dir("noise_sqli");
    let pcap_path = dir.join("sqli.pcap");
    let rules_path = dir.join("rules.json");

    let benign_req = b"GET /static/style.css HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n";
    let benign_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 4\r\n\r\nbody";
    let sqli_req = b"GET /static/search?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n";
    let sqli_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
    let trav_req = b"GET /static/../admin/secret HTTP/1.1\r\nHost: other.example.com\r\n\r\n";
    let trav_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

    let frames = vec![
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 55000, 80, 1, 0x18, benign_req),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            80,
            55000,
            1,
            0x18,
            benign_resp,
        ),
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 55001, 80, 1, 0x18, sqli_req),
        eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 55001, 1, 0x18, sqli_resp),
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 55002, 80, 1, 0x18, trav_req),
        eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 55002, 1, 0x18, trav_resp),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();
    std::fs::write(
        &rules_path,
        r#"{"domains":["cdn.example.com"],"cidrs":[],"url_prefixes":["/static/"],"ja3":[]}"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args([
            "triage",
            pcap_path.to_str().unwrap(),
            "--noise-rules",
            rules_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ns = &json["noise_summary"];
    assert_eq!(ns["http_total"], 3);
    assert_eq!(ns["http_suppressed"], 1);
    assert_eq!(ns["http_exempt"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_dns_handles_pipelined_tcp_dns_and_reverse_dot() {
    let dir = temp_dir("dns_tcp");
    let pcap_path = dir.join("dns_tcp.pcap");

    let q1 = dns_query(1, "x9k7m2q8p4z6w3r1.biz");
    let q2 = dns_a_response(
        2,
        "flux.tcp.test",
        60,
        &[
            [198, 51, 100, 1],
            [198, 51, 100, 2],
            [198, 51, 100, 3],
            [203, 0, 113, 4],
            [203, 0, 113, 5],
        ],
    );
    let mut tcp_payload = Vec::new();
    tcp_payload.extend_from_slice(&(q1.len() as u16).to_be_bytes());
    tcp_payload.extend_from_slice(&q1);
    tcp_payload.extend_from_slice(&(q2.len() as u16).to_be_bytes());
    tcp_payload.extend_from_slice(&q2);

    let frames = vec![
        eth_ipv4_tcp(
            [10, 0, 0, 10],
            [10, 0, 0, 53],
            56000,
            53,
            1,
            0x18,
            &tcp_payload,
        ),
        // Reverse-direction DoT (mid-stream capture starting from server TCP/853).
        eth_ipv4_tcp(
            [1, 1, 1, 1],
            [10, 0, 0, 15],
            853,
            56001,
            1,
            0x18,
            b"\x16\x03\x01\x00\x05hello",
        ),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();

    let out = Command::new(bin())
        .args(["dns", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        json["dga_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["domain"] == "x9k7m2q8p4z6w3r1.biz")
    );
    assert!(
        json["fast_flux_domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["domain"] == "flux.tcp.test")
    );
    assert!(
        json["doh_dot_endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "DoT" && e["dst_port"] == 853 && e["dst_ip"] == "1.1.1.1")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_mail_rejects_503_data_and_never_leaks_sasl_auth() {
    let dir = temp_dir("mail_reject");
    let pcap_path = dir.join("mail_reject.pcap");
    let secret = "c2VjcmV0LXNhc2wtdG9rZW4=";
    let c1 = b"EHLO client.test\r\nDATA\r\n";
    let s1 = b"220 mx.test ESMTP\r\n";
    let s2 = b"250 OK\r\n503 Need auth\r\n";
    let c2 = format!("AUTH PLAIN {secret}\r\nMAIL FROM:<a@test.example>\r\nDATA\r\n");
    let s3 = b"235 OK\r\n250 OK\r\n354 End\r\n";
    let c3 = b"From: a@test.example\r\nSubject: ok\r\n\r\nbody\r\n.\r\nQUIT\r\n";
    let s4 = b"250 OK\r\n";

    let frames = vec![
        eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 25, 57000, 1, 0x18, s1),
        eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 57000, 25, 1, 0x18, c1),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            57000,
            1 + s1.len() as u32,
            0x18,
            s2,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            57000,
            25,
            1 + c1.len() as u32,
            0x18,
            c2.as_bytes(),
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            57000,
            1 + (s1.len() + s2.len()) as u32,
            0x18,
            s3,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            57000,
            25,
            1 + (c1.len() + c2.len()) as u32,
            0x18,
            c3,
        ),
        eth_ipv4_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            25,
            57000,
            1 + (s1.len() + s2.len() + s3.len()) as u32,
            0x18,
            s4,
        ),
    ];
    std::fs::write(&pcap_path, build_pcap(&frames)).unwrap();

    let out = Command::new(bin())
        .args(["mail", pcap_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains(secret));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let msgs = json["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["subject"], "ok");

    let _ = std::fs::remove_dir_all(&dir);
}
