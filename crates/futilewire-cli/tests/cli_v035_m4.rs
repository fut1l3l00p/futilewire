#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_v035_m4_{tag}_{}_{}",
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

// ============================================================================
// Minimal pure-Rust TCP/PCAPNG builders
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn eth_ipv4_tcp_flags(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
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
    f.extend_from_slice(&ack.to_be_bytes());
    f.push(0x50);
    f.push(flags);
    f.extend_from_slice(&0xffffu16.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

fn eth_ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    eth_ipv4_tcp_flags(src, dst, sport, dport, seq, 0, 0x18, payload)
}

fn build_pcapng(packets: &[(u64, Vec<u8>)], dsb_secret: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    // SHB
    out.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    // IDB 0 (Ethernet, default tsresol = 10^-6 s)
    let idb_len = 20u32;
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    // Optional TLSK DSB
    if let Some(secret) = dsb_secret {
        let spad = (4 - (secret.len() % 4)) % 4;
        let dsb_len = (12 + 8 + secret.len() + spad) as u32;
        out.extend_from_slice(&10u32.to_le_bytes());
        out.extend_from_slice(&dsb_len.to_le_bytes());
        out.extend_from_slice(&0x544c_534bu32.to_le_bytes());
        out.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        out.extend_from_slice(secret);
        out.resize(out.len() + spad, 0);
        out.extend_from_slice(&dsb_len.to_le_bytes());
    }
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

// ============================================================================
// Pure-Rust RFC 8446 HKDF-Expand-Label + AES-128-GCM (using aes + sha2 only)
// ============================================================================

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&h);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(t.len() + hkdf_label.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(&hkdf_label);
        msg.push(counter);
        let block = hmac_sha256(secret, &msg);
        out.extend_from_slice(&block);
        t = block.to_vec();
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn aes128_block(cipher: &Aes128, block: [u8; 16]) -> [u8; 16] {
    let mut ga = block.into();
    cipher.encrypt_block(&mut ga);
    ga.into()
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    let r: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        if (v & 1) != 0 {
            v = (v >> 1) ^ r;
        } else {
            v >>= 1;
        }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let h_val = u128::from_be_bytes(*h);
    let mut y: u128 = 0;
    let mut feed = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y = gf128_mul(y ^ u128::from_be_bytes(blk), h_val);
        }
    };
    feed(aad);
    feed(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(lens), h_val);
    y.to_be_bytes()
}

fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let h = aes128_block(&cipher, [0u8; 16]);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ct = Vec::with_capacity(plaintext.len() + 16);
    for (ctr, chunk) in (2u32..).zip(plaintext.chunks(16)) {
        let mut cb = [0u8; 16];
        cb[..12].copy_from_slice(nonce);
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes128_block(&cipher, cb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }

    let s = ghash(&h, aad, &ct);
    let ej0 = aes128_block(&cipher, j0);
    for i in 0..16 {
        ct.push(s[i] ^ ej0[i]);
    }
    ct
}

fn tls13_encrypt_record(
    traffic_secret: &[u8; 32],
    seq: u64,
    inner_content_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    let key_vec = hkdf_expand_label(traffic_secret, b"key", b"", 16);
    let iv_vec = hkdf_expand_label(traffic_secret, b"iv", b"", 12);
    let key: [u8; 16] = key_vec.try_into().unwrap();
    let mut nonce: [u8; 12] = iv_vec.try_into().unwrap();
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    let mut inner = Vec::with_capacity(payload.len() + 1);
    inner.extend_from_slice(payload);
    inner.push(inner_content_type);

    let ct_len = inner.len() + 16;
    let aad = [
        0x17u8,
        0x03,
        0x03,
        ((ct_len >> 8) & 0xff) as u8,
        (ct_len & 0xff) as u8,
    ];
    let ct = aes128_gcm_seal(&key, &nonce, &aad, &inner);

    let mut rec = Vec::with_capacity(5 + ct.len());
    rec.extend_from_slice(&aad);
    rec.extend_from_slice(&ct);
    rec
}

fn wrap_tls_handshake_record(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(hs_type);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0x03, 0x03]); // Legacy record version TLS 1.2
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn ext_tlv(ext_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn build_tls13_client_hello(client_random: &[u8; 32], sni: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // server_name (0x0000)
    let mut sni_entry = Vec::new();
    sni_entry.push(0); // host_name
    sni_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_entry.extend_from_slice(sni.as_bytes());
    let mut sni_list = Vec::new();
    sni_list.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(&sni_entry);
    exts.extend_from_slice(&ext_tlv(0x0000, &sni_list));

    // supported_versions (0x002b): [0x0304]
    exts.extend_from_slice(&ext_tlv(0x002b, &[0x02, 0x03, 0x04]));

    // supported_groups (0x000a): x25519 (0x001d)
    exts.extend_from_slice(&ext_tlv(0x000a, &[0x00, 0x02, 0x00, 0x1d]));

    // signature_algorithms (0x000d): ed25519 (0x0807)
    exts.extend_from_slice(&ext_tlv(0x000d, &[0x00, 0x02, 0x08, 0x07]));

    // key_share (0x0033): dummy x25519 32B
    let mut ks = Vec::new();
    ks.extend_from_slice(&36u16.to_be_bytes()); // client_shares len
    ks.extend_from_slice(&0x001du16.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(&[0x11u8; 32]);
    exts.extend_from_slice(&ext_tlv(0x0033, &ks));

    // alpn (0x0010): http/1.1
    let mut alpn = Vec::new();
    alpn.extend_from_slice(&9u16.to_be_bytes());
    alpn.push(8);
    alpn.extend_from_slice(b"http/1.1");
    exts.extend_from_slice(&ext_tlv(0x0010, &alpn));

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(client_random);
    body.push(0); // legacy_session_id len
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(1);
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_tls_handshake_record(0x01, &body)
}

fn build_tls13_server_hello(server_random: &[u8; 32]) -> Vec<u8> {
    let mut exts = Vec::new();
    // supported_versions (0x002b): selected TLS 1.3 (0x0304)
    exts.extend_from_slice(&ext_tlv(0x002b, &[0x03, 0x04]));
    // key_share (0x0033): dummy x25519 32B
    let mut ks = Vec::new();
    ks.extend_from_slice(&0x001du16.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(&[0x22u8; 32]);
    exts.extend_from_slice(&ext_tlv(0x0033, &ks));

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(server_random);
    body.push(0); // legacy_session_id_echo len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_tls_handshake_record(0x02, &body)
}

fn build_synthetic_tls13_session() -> (Vec<(u64, Vec<u8>)>, String) {
    let client_ip = [198, 51, 100, 10];
    let server_ip = [203, 0, 113, 20];
    let cport = 54321u16;
    let sport = 443u16;

    let client_random: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
    let server_random: [u8; 32] = core::array::from_fn(|i| 0xb0 + i as u8);
    let chs_secret: [u8; 32] = [0x31; 32];
    let shs_secret: [u8; 32] = [0x42; 32];
    let cts_secret: [u8; 32] = [0x53; 32];
    let sts_secret: [u8; 32] = [0x64; 32];

    let keylog = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex::encode(client_random),
        hex::encode(chs_secret),
        hex::encode(client_random),
        hex::encode(shs_secret),
        hex::encode(client_random),
        hex::encode(cts_secret),
        hex::encode(client_random),
        hex::encode(sts_secret),
    );

    let ch = build_tls13_client_hello(&client_random, "tls13.example.test");
    let sh = build_tls13_server_hello(&server_random);

    // Server EncryptedExtensions (0x08) with empty extensions + Finished (0x14)
    let mut srv_hs_plain = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
    srv_hs_plain.extend_from_slice(&[0x14, 0x00, 0x00, 0x20]);
    srv_hs_plain.extend_from_slice(&[0x77; 32]);
    let srv_hs_rec = tls13_encrypt_record(&shs_secret, 0, 0x16, &srv_hs_plain);

    // Client Finished (0x14)
    let mut cli_hs_plain = vec![0x14, 0x00, 0x00, 0x20];
    cli_hs_plain.extend_from_slice(&[0x88; 32]);
    let cli_hs_rec = tls13_encrypt_record(&chs_secret, 0, 0x16, &cli_hs_plain);

    // Client HTTP/1.1 ApplicationData
    let http_req =
        b"GET /tls13-secret-ok HTTP/1.1\r\nHost: tls13.example.test\r\nConnection: close\r\n\r\n";
    let cli_app_rec = tls13_encrypt_record(&cts_secret, 0, 0x17, http_req);

    // Server HTTP/1.1 ApplicationData
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok";
    let srv_app_rec = tls13_encrypt_record(&sts_secret, 0, 0x17, http_resp);

    let mut cseq = 1u32;
    let mut sseq = 1u32;
    let mut ts = 1_700_000_000_000_000u64;
    let mut pkts = Vec::new();

    // 3-way TCP handshake
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(client_ip, server_ip, cport, sport, cseq, 0, 0x02, &[]),
    ));
    cseq += 1;
    ts += 1000;
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(server_ip, client_ip, sport, cport, sseq, cseq, 0x12, &[]),
    ));
    sseq += 1;
    ts += 1000;
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(client_ip, server_ip, cport, sport, cseq, sseq, 0x10, &[]),
    ));
    ts += 1000;

    // ClientHello
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(client_ip, server_ip, cport, sport, cseq, sseq, 0x18, &ch),
    ));
    cseq += ch.len() as u32;
    ts += 1000;

    // ServerHello
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(server_ip, client_ip, sport, cport, sseq, cseq, 0x18, &sh),
    ));
    sseq += sh.len() as u32;
    ts += 1000;

    // Server Encrypted Handshake
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(
            server_ip,
            client_ip,
            sport,
            cport,
            sseq,
            cseq,
            0x18,
            &srv_hs_rec,
        ),
    ));
    sseq += srv_hs_rec.len() as u32;
    ts += 1000;

    // Client Finished
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(
            client_ip,
            server_ip,
            cport,
            sport,
            cseq,
            sseq,
            0x18,
            &cli_hs_rec,
        ),
    ));
    cseq += cli_hs_rec.len() as u32;
    ts += 1000;

    // Client HTTP GET (encrypted)
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(
            client_ip,
            server_ip,
            cport,
            sport,
            cseq,
            sseq,
            0x18,
            &cli_app_rec,
        ),
    ));
    cseq += cli_app_rec.len() as u32;
    ts += 1000;

    // Server HTTP 200 OK (encrypted)
    pkts.push((
        ts,
        eth_ipv4_tcp_flags(
            server_ip,
            client_ip,
            sport,
            cport,
            sseq,
            cseq,
            0x18,
            &srv_app_rec,
        ),
    ));

    (pkts, keylog)
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn mcp_stdio_end_to_end_readonly_and_bounds() {
    let cap_dir = TempDir::new("mcp_src");
    let cap_path = cap_dir.0.join("mcp_case.pcapng");
    let http_req = b"GET /flag.txt?user=alice&password=secret_pw_99 HTTP/1.1\r\nHost: alpha.example.test\r\n\r\n";
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nflag{mcp_test}";
    let packets = vec![
        (
            1_700_000_000_000_000,
            eth_ipv4_tcp(
                [198, 51, 100, 10],
                [203, 0, 113, 20],
                40001,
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
                40001,
                1,
                http_resp,
            ),
        ),
    ];
    std::fs::write(&cap_path, build_pcapng(&packets, None)).unwrap();

    let mut child = Command::new(cli_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn futilewire-cli mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let send = |stdin: &mut std::process::ChildStdin, val: Value| {
            writeln!(stdin, "{val}").expect("write jsonrpc");
        };
        send(
            stdin,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        );
        // Notification must NOT emit a response.
        send(
            stdin,
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        );
        send(stdin, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
        send(
            stdin,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"triage_capture","arguments":{"path":cap_path,"redact":true}}}),
        );
        send(
            stdin,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_storyline","arguments":{"path":cap_path,"with_m4":true,"redact":true}}}),
        );
        send(
            stdin,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}),
        );
        send(
            stdin,
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"triage_capture","arguments":{"path":cap_dir.0}}}),
        );
        // Oversized line (> 1 MiB) -> error -32600
        let oversized = vec![b'x'; 1024 * 1024 + 32];
        stdin.write_all(&oversized).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().expect("wait mcp");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect();
    assert_eq!(lines.len(), 7, "expected 7 responses, got {stdout}");

    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 14);

    // triage_capture redacted
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);
    let triage_txt = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!triage_txt.contains("198.51.100.10"));
    assert!(!triage_txt.contains("mcp_case.pcapng"));

    // query_storyline redacted
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], false);
    let sl_txt = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!sl_txt.contains("198.51.100.10"));
    assert!(!sl_txt.contains("secret_pw_99"));

    // unknown tool -> JSON-RPC -32602
    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["error"]["code"], -32602);

    // invalid path (directory) -> MCP tool error isError=true
    assert_eq!(lines[5]["id"], 6);
    assert_eq!(lines[5]["result"]["isError"], true);

    // oversized line -> JSON-RPC -32600
    assert_eq!(lines[6]["error"]["code"], -32600);

    // Verify strictly zero files created inside capture dir!
    let entries: Vec<_> = std::fs::read_dir(&cap_dir.0).unwrap().collect();
    assert_eq!(entries.len(), 1, "MCP must never write to capture dir");
}

#[test]
fn storyline_with_m4_and_evidence_redact_config() {
    let cap_dir = TempDir::new("cli_m4_src");
    let out_dir = TempDir::new("cli_m4_out");
    let cap_path = cap_dir.0.join("auth_redact.pcapng");
    let req = b"GET /profile?username=\"John Doe\" HTTP/1.1\r\nHost: keep.example.org\r\nX-Custom: TopSecretToken42\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let packets = vec![
        (
            1_700_000_000_000_000,
            eth_ipv4_tcp([198, 51, 100, 5], [203, 0, 113, 6], 45001, 80, 1, req),
        ),
        (
            1_700_000_001_000_000,
            eth_ipv4_tcp([203, 0, 113, 6], [198, 51, 100, 5], 80, 45001, 1, resp),
        ),
    ];
    std::fs::write(&cap_path, build_pcapng(&packets, None)).unwrap();

    // storyline --with-m4 --redact
    let sl = Command::new(cli_bin())
        .args([
            "storyline",
            cap_path.to_str().unwrap(),
            "--with-m4",
            "--redact",
            "--format",
            "json",
        ])
        .output()
        .expect("run storyline --with-m4 --redact");
    assert!(
        sl.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&sl.stderr)
    );
    let sl_txt = String::from_utf8(sl.stdout).unwrap();
    assert!(!sl_txt.contains("198.51.100.5"));
    assert!(!sl_txt.contains("auth_redact.pcapng"));

    // evidence --redact-config
    let cfg_path = out_dir.0.join("redact.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "preserve_domains": ["keep.example.org"],
            "preserve_ips": [],
            "extra_literal_secrets": ["TopSecretToken42"],
            "extra_regex_patterns": ["tok_[0-9]+"]
        }))
        .unwrap(),
    )
    .unwrap();
    let bundle_dir = out_dir.0.join("bundle");
    let ev = Command::new(cli_bin())
        .args([
            "evidence",
            cap_path.to_str().unwrap(),
            "-o",
            bundle_dir.to_str().unwrap(),
            "--redact-config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run evidence --redact-config");
    assert!(
        ev.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ev.stderr)
    );
    let report = std::fs::read_to_string(bundle_dir.join("report.json")).unwrap();
    assert!(!report.contains("TopSecretToken42"));
    assert!(!report.contains("John Doe"));
    assert!(!report.contains("198.51.100.5"));
}

#[test]
fn real_tls13_keylog_and_dsb_decrypt_with_optional_tshark() {
    let Some(tshark_path) = futilewire_tshark::discover_tshark(None) else {
        eprintln!("跳过 TLS 1.3 tshark 端到端实测：未发现本机 tshark");
        return;
    };

    let cap_dir = TempDir::new("tls13_src");
    let key_dir = TempDir::new("tls13_key");
    let (pkts, keylog) = build_synthetic_tls13_session();

    // Variant 1: plain PCAPNG + external --keylog
    let plain_cap = cap_dir.0.join("tls13_plain.pcapng");
    let keylog_path = key_dir.0.join("sslkeylog.txt");
    std::fs::write(&plain_cap, build_pcapng(&pkts, None)).unwrap();
    std::fs::write(&keylog_path, keylog.as_bytes()).unwrap();

    let out_kl = Command::new(cli_bin())
        .args([
            "--tshark",
            tshark_path.to_str().unwrap(),
            "tls",
            plain_cap.to_str().unwrap(),
            "--keylog",
            keylog_path.to_str().unwrap(),
            "--tshark-decrypt",
            "--json",
        ])
        .output()
        .expect("run cli tls --keylog --tshark-decrypt");
    assert!(
        out_kl.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_kl.stderr)
    );
    let json_kl: Value = serde_json::from_slice(&out_kl.stdout).expect("json keylog report");
    let txt_kl = serde_json::to_string(&json_kl).unwrap();
    assert_eq!(
        json_kl["tshark_decrypt"]["used_keylog"], true,
        "report={txt_kl}"
    );
    assert!(
        txt_kl.contains("/tls13-secret-ok"),
        "expected decrypted TLS 1.3 HTTP path /tls13-secret-ok with --keylog, got: {txt_kl}"
    );

    // Variant 2: PCAPNG with embedded TLSK DSB
    let dsb_cap = cap_dir.0.join("tls13_dsb.pcapng");
    std::fs::write(&dsb_cap, build_pcapng(&pkts, Some(keylog.as_bytes()))).unwrap();

    let out_dsb = Command::new(cli_bin())
        .args([
            "--tshark",
            tshark_path.to_str().unwrap(),
            "tls",
            dsb_cap.to_str().unwrap(),
            "--tshark-decrypt",
            "--json",
        ])
        .output()
        .expect("run cli tls dsb --tshark-decrypt");
    assert!(
        out_dsb.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_dsb.stderr)
    );
    let json_dsb: Value = serde_json::from_slice(&out_dsb.stdout).expect("json dsb report");
    let txt_dsb = serde_json::to_string(&json_dsb).unwrap();
    assert_eq!(
        json_dsb["tshark_decrypt"]["detected_dsb"], true,
        "report={txt_dsb}"
    );
    assert!(
        txt_dsb.contains("/tls13-secret-ok"),
        "expected decrypted TLS 1.3 HTTP path /tls13-secret-ok with DSB, got: {txt_dsb}"
    );
}
