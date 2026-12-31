use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::bluetooth::analyze_bluetooth;
use crate::error::{CoreError, FilterError};
use crate::extract::*;
use crate::filter::filter_packets;
use crate::http::*;
use crate::model::*;
use crate::reader::index_capture;
use crate::search::*;

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "futilewire_core_test_{}_{}_{}",
        std::process::id(),
        n,
        label
    ))
}

struct FrameSpec {
    stream_id: u32,
    is_b2a: bool,
    ts_rel_us: i64,
    flags: u16,
    bytes: Vec<u8>,
}

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    // Ethernet
    frame.extend_from_slice(&[0u8; 6]);
    frame.extend_from_slice(&[1u8; 6]);
    frame.extend_from_slice(&[0x08, 0x00]);
    // IPv4
    let total_len = (20 + 20 + payload.len()) as u16;
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&[0x40, 0x00]);
    frame.push(64);
    frame.push(6);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    // TCP
    frame.extend_from_slice(&sport.to_be_bytes());
    frame.extend_from_slice(&dport.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50);
    frame.push(0x18);
    frame.extend_from_slice(&64240u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn build_index(frames: Vec<FrameSpec>, streams: Vec<StreamSummary>) -> CaptureIndex {
    let path = temp_path("cap.bin");
    let mut file = std::fs::File::create(&path).expect("create temp capture");
    let mut records = Vec::new();
    let mut offset = 0u64;
    let mut dir_b2a = vec![0u8; frames.len().div_ceil(8)];
    let mut file_size = 0u64;
    let base = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let _ = base;
    let mut base_ts = i64::MAX;
    for (i, spec) in frames.iter().enumerate() {
        file_size += spec.bytes.len() as u64;
        let _ = file_size;
        file.write_all(&spec.bytes).expect("write frame");
        records.push(PacketRecord {
            file_offset: offset,
            ts_rel_us: spec.ts_rel_us,
            caplen: spec.bytes.len() as u32,
            origlen: spec.bytes.len() as u32,
            stream_id: spec.stream_id,
            proto_flags: spec.flags,
            link_type: 1,
        });
        offset += spec.bytes.len() as u64;
        if spec.is_b2a {
            dir_b2a[i / 8] |= 1 << (i % 8);
        }
        if spec.ts_rel_us < base_ts {
            base_ts = spec.ts_rel_us;
        }
    }
    if base_ts == i64::MAX {
        base_ts = 0;
    }
    let mut stream_packets = vec![Vec::new(); streams.len()];
    for (i, spec) in frames.iter().enumerate() {
        if spec.stream_id != NO_STREAM
            && let Some(list) = stream_packets.get_mut(spec.stream_id as usize)
        {
            list.push(i as u32);
        }
    }
    let ts_missing = vec![0u8; frames.len().div_ceil(8)];
    CaptureIndex {
        path,
        format: CaptureFormat::Pcap,
        base_ts_us: base_ts,
        packets: records,
        dir_b2a,
        streams,
        meta: std::collections::HashMap::new(),
        secrets: Vec::new(),
        stats: CaptureStats::default(),
        stream_packets,
        ts_missing,
        reassembled_frags: std::collections::HashMap::new(),
        non_stream_endpoints: std::collections::HashMap::new(),
        tcp_flags_per_pkt: Vec::new(),
        btsnoop_datalink: 0,
        btsnoop_flags: Vec::new(),
        max_global_bytes: ReassemblyConfig::default().max_global_bytes,
        capture_identity: None,
    }
}

fn stream_summary(
    id: u32,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    app_proto: Option<&str>,
    packets: u32,
) -> StreamSummary {
    StreamSummary {
        id,
        proto_stream_ord: id,
        proto: TransportProto::Tcp,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::from(src_ip)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::from(dst_ip)),
        src_port,
        dst_port,
        packet_count: packets,
        bytes_a2b: 0,
        bytes_b2a: 0,
        first_pkt: 0,
        last_pkt: packets.saturating_sub(1),
        truncated: false,
        app_proto: app_proto.map(|s| s.to_string()),
    }
}

#[test]
fn chunked_and_gzip_decoding_works_with_caps() {
    let body = b"hello chunked gzip world";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body).unwrap();
    let gz = encoder.finish().unwrap();
    let mut chunked = Vec::new();
    chunked.extend_from_slice(format!("{:x};ext=1\r\n", gz.len()).as_bytes());
    chunked.extend_from_slice(&gz);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let decoded = decode_chunked(&chunked, 1024);
    assert_eq!(decoded, gz);
    let plain = decompress_body(&decoded, "gzip", 4096);
    assert_eq!(plain, body);
    assert_eq!(decompress_body(&decoded, "gzip", 5), b"hello");

    let simple = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    assert_eq!(decode_chunked(simple, 1024), b"Wikipedia");
    assert_eq!(decode_chunked(simple, 3), b"Wik");
}

#[test]
fn http_keepalive_static_spoof_and_all_404_tree() {
    let client = [10, 0, 0, 1];
    let server = [10, 0, 0, 2];
    let req1 = b"POST /shell.js HTTP/1.1\r\nHost: victim\r\nContent-Length: 0\r\n\r\n";
    let resp1_body = b"<?php echo 1; ?>";
    let resp1 = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n",
        resp1_body.len()
    );
    let req2 = b"GET /gone.js HTTP/1.1\r\nHost: victim\r\n\r\n";
    let resp2_body = b"not found";
    let resp2 = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        resp2_body.len()
    );
    let upload_body = b"------X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n------X--\r\n";
    let req3 = format!(
        "POST /upload HTTP/1.1\r\nHost: victim\r\nContent-Type: multipart/form-data; boundary=----X\r\nContent-Length: {}\r\n\r\n",
        upload_body.len()
    );
    let resp3 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

    let mut req_bytes = Vec::new();
    req_bytes.extend_from_slice(req1);
    req_bytes.extend_from_slice(req2);
    req_bytes.extend_from_slice(req3.as_bytes());
    req_bytes.extend_from_slice(upload_body);
    let mut resp_bytes = Vec::new();
    resp_bytes.extend_from_slice(resp1.as_bytes());
    resp_bytes.extend_from_slice(resp1_body);
    resp_bytes.extend_from_slice(resp2.as_bytes());
    resp_bytes.extend_from_slice(resp2_body);
    resp_bytes.extend_from_slice(resp3);

    let stream = stream_summary(0, client, server, 40000, 80, Some("HTTP"), 2);
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 40000, 80, 1000, &req_bytes),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 1000,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 40000, 5000, &resp_bytes),
        },
    ];
    let index = build_index(frames, vec![stream]);
    let txns = extract_http_transactions(&index, 4096);
    assert_eq!(txns.len(), 3);
    assert_eq!(txns[0].method, "POST");
    assert_eq!(txns[0].status, Some(200));
    assert!(txns[0].is_static_ext);
    assert!(txns[0].spoof_exempt);
    let reason = txns[0].spoof_reason.as_deref().unwrap_or("");
    assert!(reason.contains("PHP"), "reason={reason}");
    assert!(reason.contains("POST"), "reason={reason}");
    assert_eq!(txns[1].path, "/gone.js");
    assert_eq!(txns[1].status, Some(404));
    assert!(!txns[1].spoof_exempt);
    assert_eq!(txns[2].uploads.len(), 1);
    assert_eq!(txns[2].uploads[0].filename, "a.png");
    assert_eq!(txns[2].uploads[0].data, b"PNGDATA");

    let tree = build_http_path_tree(&txns);
    let gone = tree.iter().find(|n| n.path == "/gone.js").unwrap();
    assert!(gone.all_404);
    assert_eq!(gone.count, 1);
    let shell = tree.iter().find(|n| n.path == "/shell.js").unwrap();
    assert!(!shell.all_404);
    assert!(shell.is_static);
    assert!(shell.spoof_exempt);
    assert!(!shell.spoof_reasons.is_empty());

    let artifacts = extract_artifacts(&index, &txns, 4096);
    assert!(
        artifacts
            .iter()
            .any(|a| a.source == ArtifactSource::HttpUpload && a.filename == "a.png")
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn jpeg_png_polyglot_tail_detected_and_carved() {
    let client = [10, 1, 0, 1];
    let server = [10, 1, 0, 2];
    let zip_payload = b"PK\x03\x04zip-tail-data";

    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4, 0xFF, 0xD9];
    let jpeg_end = jpeg.len();
    jpeg.extend_from_slice(zip_payload);

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"....");
    png.extend_from_slice(b"IEND\xaeB\x60\x82");
    let png_end = png.len();
    png.extend_from_slice(zip_payload);

    let mut frames = Vec::new();
    let mut streams = Vec::new();
    // Stream 0: JPEG
    let req_jpg = b"GET /photo.jpg HTTP/1.1\r\nHost: img\r\n\r\n";
    let resp_jpg = {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
            jpeg.len()
        );
        let mut v = head.into_bytes();
        v.extend_from_slice(&jpeg);
        v
    };
    streams.push(stream_summary(
        0,
        client,
        server,
        41000,
        80,
        Some("HTTP"),
        2,
    ));
    frames.push(FrameSpec {
        stream_id: 0,
        is_b2a: false,
        ts_rel_us: 0,
        flags: proto::TCP | proto::HTTP,
        bytes: tcp_frame(client, server, 41000, 80, 1, req_jpg),
    });
    frames.push(FrameSpec {
        stream_id: 0,
        is_b2a: true,
        ts_rel_us: 10,
        flags: proto::TCP | proto::HTTP,
        bytes: tcp_frame(server, client, 80, 41000, 1, &resp_jpg),
    });
    // Stream 1: PNG
    let req_png = b"GET /pic.png HTTP/1.1\r\nHost: img\r\n\r\n";
    let resp_png = {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
            png.len()
        );
        let mut v = head.into_bytes();
        v.extend_from_slice(&png);
        v
    };
    streams.push(stream_summary(
        1,
        client,
        server,
        41001,
        80,
        Some("HTTP"),
        2,
    ));
    frames.push(FrameSpec {
        stream_id: 1,
        is_b2a: false,
        ts_rel_us: 20,
        flags: proto::TCP | proto::HTTP,
        bytes: tcp_frame(client, server, 41001, 80, 1, req_png),
    });
    frames.push(FrameSpec {
        stream_id: 1,
        is_b2a: true,
        ts_rel_us: 30,
        flags: proto::TCP | proto::HTTP,
        bytes: tcp_frame(server, client, 80, 41001, 1, &resp_png),
    });

    let index = build_index(frames, streams);
    let txns = extract_http_transactions(&index, 4096);
    let artifacts = extract_artifacts(&index, &txns, 4096);
    assert_eq!(artifacts.len(), 2);
    let jpg_art = artifacts
        .iter()
        .find(|a| a.filename == "photo.jpg")
        .unwrap();
    assert_eq!(jpg_art.tail_offset, Some(jpeg_end));
    assert!(jpg_art.risks.contains(&ArtifactRisk::PolyglotTail));
    assert!(jpg_art.risks.contains(&ArtifactRisk::EmbeddedMagic));
    let jpg_children = carve_polyglot_children(jpg_art);
    assert_eq!(jpg_children.len(), 1);
    assert_eq!(jpg_children[0].source, ArtifactSource::CarvedPolyglot);
    assert_eq!(jpg_children[0].parent_id, Some(jpg_art.id));
    assert_eq!(jpg_children[0].data, zip_payload);
    assert_eq!(jpg_children[0].detected_ext, "zip");

    let png_art = artifacts.iter().find(|a| a.filename == "pic.png").unwrap();
    assert_eq!(png_art.tail_offset, Some(png_end));
    assert!(png_art.risks.contains(&ArtifactRisk::PolyglotTail));
    let png_children = carve_polyglot_children(png_art);
    assert_eq!(png_children.len(), 1);
    assert_eq!(png_children[0].data, zip_payload);
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn ftp_pasv_retr_extracts_data_stream_and_credentials() {
    let client = [10, 2, 0, 1];
    let server = [10, 2, 0, 2];
    let cmds = b"USER alice\r\nPASS s3cr3t\r\nPASV\r\nRETR secret.txt\r\n";
    let replies = b"220 ready\r\n331 password\r\n227 Entering Passive Mode (10,2,0,2,195,80)\r\n150 opening\r\n226 done\r\n";
    let data = b"FTP SECRET FILE CONTENTS";

    let control = stream_summary(0, client, server, 40001, 21, Some("FTP"), 2);
    let data_stream = stream_summary(1, server, client, 50000, 40002, None, 1);
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 40001, 21, 100, cmds),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 100,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(server, client, 21, 40001, 200, replies),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 200,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50000, 40002, 300, data),
        },
    ];
    let index = build_index(frames, vec![control, data_stream]);
    let artifacts = extract_artifacts(&index, &[], 4096);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].source, ArtifactSource::FtpData);
    assert_eq!(artifacts[0].filename, "secret.txt");
    assert_eq!(artifacts[0].data, data);

    let clues = find_default_clues(&index, &[], 32);
    assert!(
        clues
            .iter()
            .any(|c| c.kind == ClueKind::Credential && c.matched == "USER alice")
    );
    assert!(
        clues
            .iter()
            .any(|c| c.kind == ClueKind::Credential && c.matched == "PASS s3cr3t")
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn smtp_base64_attachment_is_extracted() {
    let client = [10, 3, 0, 1];
    let server = [10, 3, 0, 2];
    let mail = concat!(
        "EHLO client\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n",
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: test\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n",
        "--BOUND\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"evil.bin\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "SGVsbG8gU01UUA==\r\n",
        "--BOUND--\r\n.\r\n"
    );
    let stream = stream_summary(0, client, server, 40002, 25, Some("SMTP"), 1);
    let frames = vec![FrameSpec {
        stream_id: 0,
        is_b2a: false,
        ts_rel_us: 0,
        flags: proto::TCP | proto::SMTP,
        bytes: tcp_frame(client, server, 40002, 25, 1, mail.as_bytes()),
    }];
    let index = build_index(frames, vec![stream]);
    let artifacts = extract_artifacts(&index, &[], 4096);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].source, ArtifactSource::SmtpAttachment);
    assert_eq!(artifacts[0].filename, "evil.bin");
    assert_eq!(artifacts[0].data, b"Hello SMTP");
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn export_sanitizes_names_and_quarantine_refuses_capture_dir() {
    let artifact = ExtractedArtifact {
        id: 7,
        parent_id: None,
        stream_id: 0,
        source: ArtifactSource::HttpUpload,
        filename: "../evil:na*me?.txt".to_string(),
        declared_mime: "text/plain".to_string(),
        detected_mime: String::new(),
        detected_ext: "txt".to_string(),
        size: 5,
        sha256: "a".repeat(64),
        md5: "b".repeat(32),
        entropy: 1.0,
        risks: Vec::new(),
        notes: Vec::new(),
        tail_offset: None,
        truncated: false,
        content_retained: true,
        data: b"hello".to_vec(),
    };
    let artifact = ExtractedArtifact {
        sha256: hex::encode(Sha256::digest(b"hello")),
        ..artifact
    };
    let dest = temp_path("export_dir");
    let first = export_artifact(&artifact, &dest, true).unwrap();
    let second = export_artifact(&artifact, &dest, true).unwrap();
    let name1 = first.file_name().unwrap().to_string_lossy().into_owned();
    let name2 = second.file_name().unwrap().to_string_lossy().into_owned();
    assert!(!name1.contains('/') && !name1.contains('\\'));
    assert!(!name1.contains(".."));
    assert!(!name1.contains(':') && !name1.contains('*') && !name1.contains('?'));
    assert!(name2.ends_with("_1.txt"), "name2={name2}");
    assert_eq!(std::fs::read(&first).unwrap(), b"hello");

    let capture = dest.join("capture.pcap");
    std::fs::write(&capture, b"x").unwrap();
    assert!(write_quarantined_artifact(&artifact, &capture, &dest).is_err());
    let qdir = temp_path("quarantine_dir");
    let qpath = write_quarantined_artifact(&artifact, &capture, &qdir).unwrap();
    assert_eq!(
        qpath.file_name().unwrap().to_string_lossy(),
        format!("{}.bin", artifact.sha256)
    );
    assert_eq!(std::fs::read(&qpath).unwrap(), b"hello");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&qpath).unwrap().permissions();
        perms.set_mode(0o600);
        let _ = std::fs::set_permissions(&qpath, perms);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut perms = std::fs::metadata(&qpath).unwrap().permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&qpath, perms);
    }
    let _ = std::fs::remove_file(&qpath);
    let _ = std::fs::remove_dir_all(&qdir);
    let _ = std::fs::remove_dir_all(&dest);
}

#[test]
fn default_clues_find_flags_basic_auth_password_and_uploads() {
    let base64 = base64::engine::general_purpose::STANDARD.encode("alice:secret");
    let txn = HttpTransaction {
        stream_id: 3,
        host: "example.com".to_string(),
        method: "POST".to_string(),
        path: "/login".to_string(),
        query: String::new(),
        status: Some(200),
        content_type: "text/plain".to_string(),
        req_content_type: "application/x-www-form-urlencoded".to_string(),
        req_headers: vec![("Authorization".to_string(), format!("Basic {base64}"))],
        resp_headers: Vec::new(),
        req_body: b"user=bob&password=hunter2".to_vec(),
        resp_body: b"welcome flag{unit_test_flag}".to_vec(),
        resp_filename: None,
        uploads: vec![MultipartFile {
            field_name: "file".to_string(),
            filename: "shell.php".to_string(),
            content_type: "application/x-php".to_string(),
            data: b"<?php ?>".to_vec(),
        }],
        is_static_ext: false,
        spoof_exempt: false,
        spoof_reason: None,
        request_frame: None,
        response_frame: None,
        req_body_truncated: false,
        resp_body_truncated: false,
    };
    let index = CaptureIndex {
        path: PathBuf::from("nonexistent.pcap"),
        format: CaptureFormat::Pcap,
        base_ts_us: 0,
        packets: Vec::new(),
        dir_b2a: Vec::new(),
        streams: Vec::new(),
        meta: std::collections::HashMap::new(),
        secrets: Vec::new(),
        stats: CaptureStats::default(),
        stream_packets: Vec::new(),
        ts_missing: Vec::new(),
        reassembled_frags: std::collections::HashMap::new(),
        non_stream_endpoints: std::collections::HashMap::new(),
        tcp_flags_per_pkt: Vec::new(),
        btsnoop_datalink: 0,
        btsnoop_flags: Vec::new(),
        max_global_bytes: ReassemblyConfig::default().max_global_bytes,
        capture_identity: None,
    };
    let hits = find_default_clues(&index, std::slice::from_ref(&txn), 64);
    assert!(
        hits.iter()
            .any(|h| h.kind == ClueKind::Flag && h.matched == "flag{unit_test_flag}")
    );
    assert!(
        hits.iter()
            .any(|h| h.kind == ClueKind::Credential && h.matched == "alice:secret")
    );
    assert!(
        hits.iter()
            .any(|h| h.kind == ClueKind::Credential && h.matched.contains("hunter2"))
    );
    assert!(
        hits.iter()
            .any(|h| h.kind == ClueKind::UploadFilename && h.matched == "shell.php")
    );

    let regex_hits = search_clues(&index, std::slice::from_ref(&txn), r"flag\{[^}]+\}", 8).unwrap();
    assert!(
        regex_hits
            .iter()
            .any(|h| h.matched == "flag{unit_test_flag}")
    );
}

#[test]
fn frame_time_relative_filter_works() {
    let path = temp_path("time.pcap");
    let frame = tcp_frame([10, 9, 0, 1], [10, 9, 0, 2], 5555, 80, 1, b"");
    std::fs::write(&path, &frame).unwrap();
    let records = vec![
        PacketRecord {
            file_offset: 0,
            ts_rel_us: 5_000_000,
            caplen: frame.len() as u32,
            origlen: frame.len() as u32,
            stream_id: 0,
            proto_flags: proto::TCP,
            link_type: 1,
        },
        PacketRecord {
            file_offset: 0,
            ts_rel_us: 15_500_000,
            caplen: frame.len() as u32,
            origlen: frame.len() as u32,
            stream_id: 0,
            proto_flags: proto::TCP,
            link_type: 1,
        },
    ];
    let index = CaptureIndex {
        path: path.clone(),
        format: CaptureFormat::Pcap,
        base_ts_us: 0,
        packets: records,
        dir_b2a: vec![0],
        streams: vec![stream_summary(
            0,
            [10, 9, 0, 1],
            [10, 9, 0, 2],
            5555,
            80,
            None,
            2,
        )],
        meta: std::collections::HashMap::new(),
        secrets: Vec::new(),
        stats: CaptureStats::default(),
        stream_packets: vec![vec![0, 1]],
        ts_missing: vec![0u8; 1],
        reassembled_frags: std::collections::HashMap::new(),
        non_stream_endpoints: std::collections::HashMap::new(),
        tcp_flags_per_pkt: Vec::new(),
        btsnoop_datalink: 0,
        btsnoop_flags: Vec::new(),
        max_global_bytes: ReassemblyConfig::default().max_global_bytes,
        capture_identity: None,
    };
    assert_eq!(
        filter_packets(
            &index,
            "frame.time_relative >= 10.5 && frame.time_relative <= 25.0"
        )
        .unwrap(),
        vec![1]
    );
    assert_eq!(
        filter_packets(&index, "frame.time_relative == 5.0").unwrap(),
        vec![0]
    );
    assert_eq!(
        filter_packets(&index, "frame.time_relative > 5.0").unwrap(),
        vec![1]
    );
    assert_eq!(
        filter_packets(&index, "frame.time_relative != 5.0").unwrap(),
        vec![1]
    );
    let _ = std::fs::remove_file(&path);
}

fn sample_artifact(data: &[u8]) -> ExtractedArtifact {
    ExtractedArtifact {
        id: 1,
        parent_id: None,
        stream_id: 0,
        source: ArtifactSource::HttpResponse,
        filename: "sample.bin".to_string(),
        declared_mime: "application/octet-stream".to_string(),
        detected_mime: String::new(),
        detected_ext: "bin".to_string(),
        size: data.len(),
        sha256: hex::encode(Sha256::digest(data)),
        md5: String::new(),
        entropy: 0.0,
        risks: Vec::new(),
        notes: Vec::new(),
        tail_offset: None,
        truncated: false,
        content_retained: true,
        data: data.to_vec(),
    }
}

fn minimal_gif() -> Vec<u8> {
    let mut g = Vec::new();
    g.extend_from_slice(b"GIF89a");
    // Logical Screen Descriptor: 1x1, global color table of 2 entries.
    g.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]);
    g.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
    g.push(0x2C);
    g.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0, 0x00]);
    g.push(0x02);
    g.push(0x02);
    g.extend_from_slice(&[0x44, 0x01]);
    g.push(0x00);
    g.push(0x3B);
    g
}

fn build_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let local_off = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn http_txn(path: &str, content_type: &str, body: &[u8]) -> HttpTransaction {
    HttpTransaction {
        stream_id: 0,
        host: "example".to_string(),
        method: "GET".to_string(),
        path: path.to_string(),
        query: String::new(),
        status: Some(200),
        content_type: content_type.to_string(),
        req_content_type: String::new(),
        req_headers: Vec::new(),
        resp_headers: Vec::new(),
        req_body: Vec::new(),
        resp_body: body.to_vec(),
        resp_filename: None,
        uploads: Vec::new(),
        is_static_ext: false,
        spoof_exempt: false,
        spoof_reason: None,
        request_frame: None,
        response_frame: None,
        req_body_truncated: false,
        resp_body_truncated: false,
    }
}

#[test]
fn gif_tail_with_php_semicolons_detected() {
    let gif = minimal_gif();
    let mut body = gif.clone();
    body.extend_from_slice(b"<?php echo 1; ?>");
    let index = build_index(Vec::new(), Vec::new());
    let txn = http_txn("/poly.gif", "image/gif", &body);
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].tail_offset, Some(gif.len()));
    assert!(artifacts[0].risks.contains(&ArtifactRisk::PolyglotTail));
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn valid_two_entry_zip_is_not_flagged_as_embedded_magic() {
    let zip = build_store_zip(&[("a.txt", b"hello"), ("b.txt", b"world")]);
    let second = zip.windows(4).skip(1).position(|w| w == b"PK\x03\x04");
    assert!(
        second.is_some(),
        "zip must contain an internal local header"
    );
    let index = build_index(Vec::new(), Vec::new());
    let txn = http_txn("/archive.zip", "application/zip", &zip);
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    assert!(
        !artifacts[0].risks.contains(&ArtifactRisk::EmbeddedMagic),
        "notes={:?}",
        artifacts[0].notes
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn quarantine_write_is_idempotent_and_validates_sha() {
    let data = b"quarantine-idempotent-data";
    let artifact = sample_artifact(data);
    let cap_dir = temp_path("q_capture_dir");
    std::fs::create_dir_all(&cap_dir).unwrap();
    let capture = cap_dir.join("q_capture.pcap");
    std::fs::write(&capture, b"x").unwrap();
    let qdir = temp_path("q_idempotent_dir");
    let first = write_quarantined_artifact(&artifact, &capture, &qdir).unwrap();
    let second = write_quarantined_artifact(&artifact, &capture, &qdir).unwrap();
    assert_eq!(first, second);
    assert_eq!(std::fs::read(&first).unwrap(), data);

    // Subdirectory inside capture dir must be rejected (L-15).
    let nested_qdir = cap_dir.join("nested_quarantine");
    assert!(write_quarantined_artifact(&artifact, &capture, &nested_qdir).is_err());

    let mut bad = artifact.clone();
    bad.sha256 = "0".repeat(64);
    assert!(write_quarantined_artifact(&bad, &capture, &qdir).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&first).unwrap().permissions();
        perms.set_mode(0o600);
        let _ = std::fs::set_permissions(&first, perms);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut perms = std::fs::metadata(&first).unwrap().permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&first, perms);
    }
    let _ = std::fs::remove_file(&first);
    let _ = std::fs::remove_dir_all(&qdir);
    let _ = std::fs::remove_dir_all(&cap_dir);
}

#[test]
fn http_artifact_filtering_and_truncation_budget() {
    let index = build_index(Vec::new(), Vec::new());
    let html = http_txn(
        "/index.html",
        "text/html",
        b"<!doctype html><html><body>ordinary page content</body></html>",
    );
    let json = http_txn(
        "/data.json",
        "application/json",
        b"{\"hello\":\"ordinary json response body\"}",
    );
    let binary = http_txn("/blob", "application/octet-stream", b"BINARYDATA");
    let mut disposition = http_txn("/download", "text/plain", b"plain-file");
    disposition.resp_filename = Some("download.bin".to_string());
    let mut spoof = http_txn("/fake.js", "text/plain", b"console.log(1);");
    spoof.is_static_ext = true;
    spoof.spoof_exempt = true;
    let txns = vec![html, json, binary, disposition, spoof];
    let artifacts = extract_artifacts(&index, &txns, 4096);
    assert_eq!(
        artifacts.len(),
        3,
        "artifacts={:?}",
        artifacts
            .iter()
            .map(|a| (&a.filename, &a.detected_mime, &a.declared_mime))
            .collect::<Vec<_>>()
    );
    assert!(!artifacts.iter().any(|a| a.filename == "index.html"));
    assert!(artifacts.iter().any(|a| a.filename == "download.bin"));
    assert!(artifacts.iter().any(|a| a.filename == "fake.js"));
    assert!(
        artifacts
            .iter()
            .any(|a| a.declared_mime == "application/octet-stream")
    );

    let big_body = vec![b'A'; 200];
    let big = http_txn("/big.bin", "application/octet-stream", &big_body);
    let capped = extract_artifacts(&index, &[big], 64);
    assert_eq!(capped.len(), 1);
    assert!(capped[0].truncated);
    assert_eq!(capped[0].data.len(), 64);

    let mut budgeted_index = build_index(Vec::new(), Vec::new());
    budgeted_index.max_global_bytes = 60;
    let t1 = http_txn("/one.bin", "application/octet-stream", &[b'B'; 50]);
    let t2 = http_txn("/two.bin", "application/octet-stream", &[b'C'; 50]);
    let budgeted = extract_artifacts(&budgeted_index, &[t1, t2], 4096);
    assert_eq!(budgeted.len(), 2);
    let total: usize = budgeted.iter().map(|a| a.data.len()).sum();
    assert!(total <= 60);
    assert!(budgeted[1].truncated);

    let _ = std::fs::remove_file(&index.path);
    let _ = std::fs::remove_file(&budgeted_index.path);
}

fn write_pcap_packets(path: &Path, packets: &[(i64, Vec<u8>)]) {
    let mut out = Vec::new();
    // Classic PCAP LE microsecond header (DLT_EN10MB = 1).
    out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (ts_us, frame) in packets {
        let sec = (*ts_us / 1_000_000) as u32;
        let usec = (*ts_us % 1_000_000) as u32;
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    std::fs::write(path, out).unwrap();
}

fn eth_ipv4_frag(
    src: [u8; 4],
    dst: [u8; 4],
    id: u16,
    proto: u8,
    frag_off_bytes: u16,
    mf: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    out.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + payload.len()) as u16;
    let flags_frag = (if mf { 0x2000u16 } else { 0u16 }) | (frag_off_bytes / 8);
    out.extend_from_slice(&[0x45, 0x00]);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags_frag.to_be_bytes());
    out.extend_from_slice(&[64, proto, 0x00, 0x00]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(payload);
    out
}

fn tcp_segment(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.push(0x50); // 20-byte header
    out.push(flags);
    out.extend_from_slice(&4096u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(payload);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_segment(sport, dport, seq, ack, flags, payload);
    eth_ipv4_frag(src, dst, 0x0042, 6, 0, false, &tcp)
}

#[test]
fn fragmented_tcp_follow_stream_and_detail_restore_payload() {
    let payload = b"HELLO_FRAGMENTED_TCP_STREAM_PAYLOAD";
    let tcp = tcp_segment(44444, 80, 100, 0, 0x18, payload);
    // Split at 16-byte boundary (valid IPv4 fragment offset multiple of 8).
    let (frag1, frag2) = tcp.split_at(16);
    let p1 = eth_ipv4_frag([10, 0, 0, 1], [10, 0, 0, 2], 0x1234, 6, 0, true, frag1);
    let p2 = eth_ipv4_frag([10, 0, 0, 1], [10, 0, 0, 2], 0x1234, 6, 16, false, frag2);

    let path = temp_path("frag_tcp_h03.pcap");
    write_pcap_packets(
        &path,
        &[(1_700_000_000_000_000, p1), (1_700_000_000_010_000, p2)],
    );

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(index.streams.len(), 1);
    let followed = index.follow_stream(0, 4096).unwrap();
    let collected: Vec<u8> = followed
        .segments
        .iter()
        .flat_map(|s| s.data.iter().copied())
        .collect();
    assert_eq!(collected, payload);

    let detail = index.read_packet_detail(1).unwrap();
    assert!(
        detail.layers.iter().any(|l| l.name.contains("TCP")),
        "expected TCP layer in reassembled detail, got {:?}",
        detail.layers.iter().map(|l| &l.name).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tcp_five_tuple_reuse_splits_streams_but_syn_retransmit_keeps_stream() {
    let syn1 = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 1000, 0, 0x02, b"");
    let syn1_retx = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 1000, 0, 0x02, b"");
    let fin1 = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 1001, 0, 0x11, b"");
    let syn2 = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 9000, 0, 0x02, b"");
    let syn3_diff_isn =
        build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 20000, 0, 0x02, b"");

    let path = temp_path("tcp_reuse_h05.pcap");
    write_pcap_packets(
        &path,
        &[
            (1_000_000, syn1),
            (1_100_000, syn1_retx),
            (1_200_000, fin1),
            (1_300_000, syn2),
            (1_400_000, syn3_diff_isn),
        ],
    );
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(
        index.packets[0].stream_id, index.packets[1].stream_id,
        "SYN retransmit must share stream"
    );
    assert_ne!(
        index.packets[0].stream_id, index.packets[3].stream_id,
        "SYN after FIN must open new stream"
    );
    assert_ne!(
        index.packets[3].stream_id, index.packets[4].stream_id,
        "pure SYN with new ISN must open new stream"
    );
    assert_eq!(index.streams.len(), 3);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn mixed_spb_and_epb_pcapng_does_not_poison_duration() {
    let mut ng = Vec::new();
    let push_block = |buf: &mut Vec<u8>, btype: u32, body: &[u8]| {
        let total = (12 + body.len()) as u32;
        buf.extend_from_slice(&btype.to_le_bytes());
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(&total.to_le_bytes());
    };
    // SHB
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_block(&mut ng, 0x0a0d_0d0a, &shb);
    // IDB (Ethernet)
    let mut idb = Vec::new();
    idb.extend_from_slice(&1u16.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    push_block(&mut ng, 1, &idb);

    let frame = build_tcp_frame([10, 2, 0, 1], [10, 2, 0, 2], 1234, 80, 1, 0, 0x02, b"");
    let pad_len = (4 - (frame.len() % 4)) % 4;
    // SPB (no timestamp)
    let mut spb = Vec::new();
    spb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    spb.extend_from_slice(&frame);
    spb.resize(spb.len() + pad_len, 0);
    push_block(&mut ng, 3, &spb);

    // EPB at 2026-ish epoch (2 seconds apart)
    for delta in [0u64, 2_000_000u64] {
        let ts = 1_790_000_000_000_000u64 + delta;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&((ts & 0xffff_ffff) as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(&frame);
        epb.resize(epb.len() + pad_len, 0);
        push_block(&mut ng, 6, &epb);
    }

    let path = temp_path("mixed_spb_epb_m04.pcapng");
    std::fs::write(&path, ng).unwrap();
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(index.packets.len(), 3);
    assert_eq!(index.stats.no_ts_count, 1);
    assert!(!index.packet_has_timestamp(0));
    assert!(index.packet_has_timestamp(1));
    assert_eq!(index.packets[0].ts_rel_us, 0);
    assert_eq!(index.stats.duration_ms, 2000);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bare_protocol_names_trigger_tshark_fallback() {
    let index = build_index(Vec::new(), Vec::new());
    for proto in ["ssh", "smb2", "quic", "kerberos", "icmpv6"] {
        let err = filter_packets(&index, proto).unwrap_err();
        assert_eq!(err, FilterError::NeedsTshark(proto.to_string()));
    }
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn filter_fast_path_works_without_capture_file_on_disk() {
    let frame = build_tcp_frame([10, 8, 0, 1], [10, 8, 0, 2], 51234, 443, 1, 0, 0x02, b"");
    let path = temp_path("zero_io_filter_h02.pcap");
    write_pcap_packets(&path, &[(1_700_000_000_000_000, frame)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    // Remove the file completely to prove common filters hit the zero-I/O fast path!
    std::fs::remove_file(&path).unwrap();

    assert_eq!(filter_packets(&index, "tcp").unwrap(), vec![0]);
    assert_eq!(
        filter_packets(&index, "ip.addr == 10.8.0.1").unwrap(),
        vec![0]
    );
    assert_eq!(filter_packets(&index, "tcp.port == 443").unwrap(), vec![0]);
    assert_eq!(filter_packets(&index, "tcp.stream == 0").unwrap(), vec![0]);
}

#[test]
fn pcapng_mismatched_trailer_increments_malformed_and_stops() {
    let mut ng = Vec::new();
    // SHB with valid trailer
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    let total = (12 + shb.len()) as u32;
    ng.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
    ng.extend_from_slice(&total.to_le_bytes());
    ng.extend_from_slice(&shb);
    ng.extend_from_slice(&total.to_le_bytes());
    // Corrupted IDB block with mismatched trailer
    let idb_total = 20u32;
    ng.extend_from_slice(&1u32.to_le_bytes());
    ng.extend_from_slice(&idb_total.to_le_bytes());
    ng.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0, 0]);
    ng.extend_from_slice(&999u32.to_le_bytes()); // bad trailer!

    let path = temp_path("bad_trailer_l01.pcapng");
    std::fs::write(&path, ng).unwrap();
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert!(index.stats.malformed_count >= 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn ftp_state_machine_skips_list_stream_and_pairs_retr() {
    let client = [10, 3, 0, 1];
    let server = [10, 3, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                41000,
                1,
                b"227 Entering Passive Mode (10,3,0,2,195,80)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 41000, 21, 1, b"LIST\r\n"),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(
                server,
                client,
                50000,
                41001,
                1,
                b"-r--r--r-- 1 ftp ftp 123 brochure.pdf\r\n",
            ),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 30,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                41000,
                50,
                b"227 Entering Passive Mode (10,3,0,2,195,81)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 40,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 41000, 21, 10, b"RETR real.bin\r\n"),
        },
        FrameSpec {
            stream_id: 2,
            is_b2a: false,
            ts_rel_us: 50,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50001, 41002, 1, b"REAL_FILE_PAYLOAD"),
        },
    ];
    let streams = vec![
        stream_summary(0, client, server, 41000, 21, Some("FTP"), 4),
        stream_summary(1, server, client, 50000, 41001, None, 1),
        stream_summary(2, server, client, 50001, 41002, None, 1),
    ];
    let index = build_index(frames, streams);
    let artifacts = extract_artifacts(&index, &[], 4096);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].filename, "real.bin");
    assert_eq!(artifacts[0].data, b"REAL_FILE_PAYLOAD");
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn default_clues_skip_empty_passwords_and_scan_raw_streams() {
    let client = [10, 4, 0, 1];
    let server = [10, 4, 0, 2];
    let frames = vec![FrameSpec {
        stream_id: 0,
        is_b2a: false,
        ts_rel_us: 0,
        flags: proto::TCP,
        bytes: tcp_frame(
            client,
            server,
            42000,
            9999,
            1,
            b"banner: flag{raw_non_http_clue}\n",
        ),
    }];
    let index = build_index(
        frames,
        vec![stream_summary(0, client, server, 42000, 9999, None, 1)],
    );
    let mut txn = http_txn("/login", "text/plain", b"ok");
    txn.method = "POST".to_string();
    txn.req_body = b"user=alice&password=&token=   ".to_vec();
    txn.stream_id = 99;
    let clues = find_default_clues(&index, &[txn], 32);
    assert!(clues.iter().any(|c| c.kind == ClueKind::Flag
        && c.matched == "flag{raw_non_http_clue}"
        && c.frame_number == Some(1)));
    assert!(
        !clues
            .iter()
            .any(|c| c.kind == ClueKind::Credential && c.matched.trim().ends_with('='))
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn filter_supports_cidr_and_operator_aliases() {
    let frame = build_tcp_frame(
        [10, 8, 12, 34],
        [192, 168, 1, 5],
        51234,
        443,
        1,
        0,
        0x18,
        b"hi",
    );
    let path = temp_path("filter_cidr_alias_l11.pcap");
    write_pcap_packets(&path, &[(1_700_000_000_000_000, frame)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();

    assert_eq!(
        filter_packets(&index, "ip.addr == 10.0.0.0/8").unwrap(),
        vec![0]
    );
    assert_eq!(
        filter_packets(&index, "ip.src == 10.8.12.0/24").unwrap(),
        vec![0]
    );
    assert!(
        filter_packets(&index, "ip.src == 172.16.0.0/12")
            .unwrap()
            .is_empty()
    );
    assert_eq!(filter_packets(&index, "tcp.port eq 443").unwrap(), vec![0]);
    assert!(
        filter_packets(&index, "tcp.port ne 443")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        filter_packets(&index, "frame.cap_len gt 0").unwrap(),
        vec![0]
    );
    assert_eq!(
        filter_packets(&index, "tcp.flags.push == 1").unwrap(),
        vec![0]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn http_rfc5987_filename_and_chunked_trailer_work() {
    let chunked = b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n";
    let decoded = decode_chunked(chunked, 1024);
    assert_eq!(decoded, b"hello");

    let client = [10, 5, 0, 1];
    let server = [10, 5, 0, 2];
    let req = b"GET /dl HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a;b.txt\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95.txt\r\nContent-Length: 4\r\n\r\ndata";
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 43000, 80, 1, req),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 10,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 43000, 1, resp),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(
            0,
            client,
            server,
            43000,
            80,
            Some("HTTP"),
            2,
        )],
    );
    let txns = extract_http_transactions(&index, 4096);
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].resp_filename.as_deref(), Some("测试.txt"));
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn budget_exhausted_artifact_refuses_zero_byte_export() {
    let mut index = build_index(Vec::new(), Vec::new());
    index.max_global_bytes = 5;
    let body = b"<?php echo 1; ?>\n<?php echo 2; ?>";
    let txn = http_txn("/shell.php", "application/octet-stream", body);
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    assert!(artifacts[0].truncated);
    assert!(artifacts[0].data.is_empty());

    let out_dir = temp_path("n01_export_refuse");
    let err = export_artifact(&artifacts[0], &out_dir, true).unwrap_err();
    assert!(err.to_string().contains("0 字节") || err.to_string().contains("未保留"));
    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn php_file_with_multiple_php_tags_is_not_flagged_embedded_magic() {
    let index = build_index(Vec::new(), Vec::new());
    let body = b"<?php echo 1; ?>\n<?php echo 2; ?>";
    let mut txn = http_txn("/shell.php", "application/x-php", body);
    txn.resp_filename = Some("shell.php".to_string());
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    assert!(
        !artifacts[0].risks.contains(&ArtifactRisk::EmbeddedMagic),
        "risks={:?}",
        artifacts[0].risks
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn ftp_control_retransmit_does_not_duplicate_or_misbind() {
    let client = [10, 6, 0, 1];
    let server = [10, 6, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                45000,
                1,
                b"227 Entering Passive Mode (10,6,0,2,195,80)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 45000, 21, 10, b"RETR a.txt\r\n"),
        },
        // Exact TCP retransmission of RETR a.txt (same seq=10, same payload len)
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 15,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 45000, 21, 10, b"RETR a.txt\r\n"),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50000, 45001, 1, b"DATA-ONE-REAL"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 30,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                45000,
                50,
                b"227 Entering Passive Mode (10,6,0,2,195,81)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 2,
            is_b2a: false,
            ts_rel_us: 40,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50001, 45002, 1, b"DATA-TWO-NEXT"),
        },
    ];
    let streams = vec![
        stream_summary(0, client, server, 45000, 21, Some("FTP"), 4),
        stream_summary(1, server, client, 50000, 45001, None, 1),
        stream_summary(2, server, client, 50001, 45002, None, 1),
    ];
    let index = build_index(frames, streams);
    let artifacts = extract_artifacts(&index, &[], 4096);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].filename, "a.txt");
    assert_eq!(artifacts[0].data, b"DATA-ONE-REAL");
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn tcp_midstream_data_then_pure_syn_splits_stream() {
    let data = build_tcp_frame(
        [10, 7, 0, 1],
        [10, 7, 0, 2],
        50000,
        80,
        100,
        1,
        0x18,
        b"old",
    );
    let syn = build_tcp_frame([10, 7, 0, 1], [10, 7, 0, 2], 50000, 80, 5000, 0, 0x02, b"");
    let path = temp_path("n03_midstream_syn.pcap");
    write_pcap_packets(&path, &[(1_000_000, data), (1_100_000, syn)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(index.streams.len(), 2);
    assert_ne!(index.packets[0].stream_id, index.packets[1].stream_id);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn http_global_budget_sets_body_truncated_flags() {
    let client = [10, 9, 0, 1];
    let server = [10, 9, 0, 2];
    let req = b"GET /blob HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: 20\r\n\r\n12345678901234567890";
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 44000, 80, 1, req),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 10,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 44000, 1, resp),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(
            0,
            client,
            server,
            44000,
            80,
            Some("HTTP"),
            2,
        )],
    );
    let txns = extract_http_transactions_budgeted(&index, 1024, 5);
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].resp_body.len(), 5);
    assert!(txns[0].resp_body_truncated);
    assert!(!txns[0].req_body_truncated);
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn ipv6_endpoint_formats_with_brackets_and_stream_ords_align() {
    let v6a: std::net::IpAddr = "2001:db8::1".parse().unwrap();
    let v6b: std::net::IpAddr = "2001:db8::2".parse().unwrap();
    assert_eq!(
        CaptureIndex::format_endpoint(v6a, 40000),
        "[2001:db8::1]:40000"
    );
    assert_eq!(CaptureIndex::format_endpoint(v6b, 0), "2001:db8::2");

    let mut tcp0 = stream_summary(0, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, None, 1);
    tcp0.proto_stream_ord = 0;
    let mut udp0 = stream_summary(1, [10, 0, 0, 1], [10, 0, 0, 3], 2000, 53, None, 1);
    udp0.proto = TransportProto::Udp;
    udp0.proto_stream_ord = 0;
    let mut tcp1 = stream_summary(2, [10, 0, 0, 1], [10, 0, 0, 4], 3000, 443, None, 1);
    tcp1.proto_stream_ord = 1;
    let index = build_index(Vec::new(), vec![tcp0, udp0, tcp1]);
    assert_eq!(index.proto_stream_ord_for(2), Some(1));
    assert_eq!(index.proto_stream_ord_for(1), Some(0));
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn btsnoop_rejects_unsupported_version_and_bcsp_h5_datalinks() {
    for (ver, dl) in [(2u32, 1002u32), (1, 1003), (1, 1004), (1, 9999)] {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"btsnoop\0");
        raw.extend_from_slice(&ver.to_be_bytes());
        raw.extend_from_slice(&dl.to_be_bytes());
        let path = temp_path(&format!("btsnoop_bad_{ver}_{dl}.log"));
        std::fs::write(&path, raw).unwrap();
        let err = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap_err();
        assert!(
            matches!(err, CoreError::UnsupportedFormat(_)),
            "expected UnsupportedFormat for ver={ver} dl={dl}, got {err:?}"
        );
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn btsnoop_h1_1001_and_monitor_2001_parse_accurately() {
    // H1 (1001): raw command without H4 type byte, flags=0x02 (cmd/tx)
    let mut raw_h1 = Vec::new();
    raw_h1.extend_from_slice(b"btsnoop\0");
    raw_h1.extend_from_slice(&1u32.to_be_bytes());
    raw_h1.extend_from_slice(&1001u32.to_be_bytes());
    let cmd_body = [0x03u8, 0x0c, 0x00];
    raw_h1.extend_from_slice(&(cmd_body.len() as u32).to_be_bytes());
    raw_h1.extend_from_slice(&(cmd_body.len() as u32).to_be_bytes());
    raw_h1.extend_from_slice(&0x02u32.to_be_bytes());
    raw_h1.extend_from_slice(&0u32.to_be_bytes());
    raw_h1.extend_from_slice(&0x00dc_ddb3_0f2f_8000i64.to_be_bytes());
    raw_h1.extend_from_slice(&cmd_body);
    let path_h1 = temp_path("btsnoop_h1_1001.log");
    std::fs::write(&path_h1, raw_h1).unwrap();
    let idx_h1 = index_capture(&path_h1, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(idx_h1.packets[0].link_type, linktype::BLUETOOTH_HCI_H4);
    let bt_h1 = analyze_bluetooth(&idx_h1).unwrap();
    assert_eq!(bt_h1.hci_cmd_packets, 1);
    let _ = std::fs::remove_file(&path_h1);

    // Monitor (2001): BlueZ btmon stores opcode in record flags (low 16 bits) and raw HCI bytes in payload.
    let mut raw_mon = Vec::new();
    raw_mon.extend_from_slice(b"btsnoop\0");
    raw_mon.extend_from_slice(&1u32.to_be_bytes());
    raw_mon.extend_from_slice(&2001u32.to_be_bytes());
    let push_mon_rec = |buf: &mut Vec<u8>, flags: u32, body: &[u8]| {
        buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
        buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0x00dc_ddb3_0f2f_8000i64.to_be_bytes());
        buf.extend_from_slice(body);
    };
    push_mon_rec(&mut raw_mon, 0x0000_0002, &[0x03, 0x0c, 0x00]); // HCI Command TX
    push_mon_rec(
        &mut raw_mon,
        0x0000_0003,
        &[0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00],
    ); // HCI Event RX
    push_mon_rec(
        &mut raw_mon,
        0x0000_0005,
        &[
            0x01, 0x00, 0x08, 0x00, 0x04, 0x00, 0x04, 0x00, 0x12, 0x05, 0x00, b'H',
        ],
    ); // ACL RX ATT Write
    let path_mon = temp_path("btsnoop_mon_2001.log");
    std::fs::write(&path_mon, raw_mon).unwrap();
    let idx_mon = index_capture(&path_mon, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert_eq!(
        idx_mon.packets[0].link_type,
        linktype::BLUETOOTH_LINUX_MONITOR
    );
    let bt_mon = analyze_bluetooth(&idx_mon).unwrap();
    assert_eq!(bt_mon.hci_cmd_packets, 1);
    assert_eq!(bt_mon.hci_event_packets, 1);
    assert_eq!(bt_mon.hci_acl_packets, 1);
    assert_eq!(bt_mon.att_packets, 1);
    let _ = std::fs::remove_file(&path_mon);
}

#[test]
fn filter_missing_file_returns_io_error_not_syntax() {
    let frame = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 1234, 80, 1, 0, 0x18, b"hi");
    let path = temp_path("n10_missing_file.pcap");
    write_pcap_packets(&path, &[(1_700_000_000_000_000, frame)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    std::fs::remove_file(&path).unwrap();
    let err = filter_packets(&index, "ip.ttl == 64").unwrap_err();
    assert!(
        matches!(err, FilterError::Io(_)),
        "expected FilterError::Io, got {err:?}"
    );
}

#[test]
fn spb_without_timestamp_does_not_match_time_relative_zero() {
    let mut ng = Vec::new();
    let push_block = |buf: &mut Vec<u8>, btype: u32, body: &[u8]| {
        let total = (12 + body.len()) as u32;
        buf.extend_from_slice(&btype.to_le_bytes());
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(&total.to_le_bytes());
    };
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_block(&mut ng, 0x0a0d_0d0a, &shb);
    let mut idb = Vec::new();
    idb.extend_from_slice(&1u16.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    push_block(&mut ng, 1, &idb);
    let frame = build_tcp_frame([10, 2, 0, 1], [10, 2, 0, 2], 1234, 80, 1, 0, 0x02, b"");
    let pad_len = (4 - (frame.len() % 4)) % 4;
    let mut spb = Vec::new();
    spb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    spb.extend_from_slice(&frame);
    spb.resize(spb.len() + pad_len, 0);
    push_block(&mut ng, 3, &spb);

    let path = temp_path("n12_spb_filter.pcapng");
    std::fs::write(&path, ng).unwrap();
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    assert!(!index.packet_has_timestamp(0));
    assert!(
        filter_packets(&index, "frame.time_relative == 0")
            .unwrap()
            .is_empty()
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wifi_80211_carrying_tcp_keeps_tcp_label() {
    let mut index = build_index(Vec::new(), Vec::new());
    index.packets.push(PacketRecord {
        file_offset: 0,
        ts_rel_us: 0,
        caplen: 0,
        origlen: 60,
        stream_id: NO_STREAM,
        proto_flags: proto::WIRELESS_80211 | proto::IPV4 | proto::TCP,
        link_type: 127,
    });
    assert_eq!(index.packet_protocol_label(0), "TCP");
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn misspelled_bare_field_returns_unknown_field_not_needs_tshark() {
    let index = build_index(Vec::new(), Vec::new());
    assert_eq!(
        filter_packets(&index, "htpo").unwrap_err(),
        FilterError::UnknownField("htpo".to_string())
    );
    assert_eq!(
        filter_packets(&index, "ssh").unwrap_err(),
        FilterError::NeedsTshark("ssh".to_string())
    );
    assert_eq!(
        filter_packets(&index, "custom.proto.field").unwrap_err(),
        FilterError::NeedsTshark("custom.proto.field".to_string())
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn tcp_flags_filter_runs_zero_io_without_capture_file() {
    let frame = build_tcp_frame([10, 1, 0, 1], [10, 1, 0, 2], 50000, 80, 1, 0, 0x18, b"hi");
    let path = temp_path("n15b_tcp_flags_zero_io.pcap");
    write_pcap_packets(&path, &[(1_700_000_000_000_000, frame)]);
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
    std::fs::remove_file(&path).unwrap();

    assert_eq!(
        filter_packets(&index, "tcp.flags.push == 1").unwrap(),
        vec![0]
    );
    assert_eq!(
        filter_packets(&index, "tcp.flags.ack == 1").unwrap(),
        vec![0]
    );
    assert!(
        filter_packets(&index, "tcp.flags.syn == 1")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn http_and_artifacts_share_single_global_budget() {
    let mut index = build_index(Vec::new(), Vec::new());
    index.max_global_bytes = 50;
    let txn = http_txn("/a.bin", "application/octet-stream", &[b'X'; 40]);
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    // 40 (HTTP) + 40 (artifact) > 50 shared budget -> artifact body dropped cleanly.
    assert!(!artifacts[0].content_retained);
    assert!(artifacts[0].truncated);
    assert!(artifacts[0].data.is_empty());
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn search_clues_decoded_finds_url_base64_and_hex_flags() {
    let b64 = base64::engine::general_purpose::STANDARD.encode("flag{b64_decoded_ok}");
    let hex_flag = hex::encode("flag{hex_decoded_ok}");
    let mut txn = http_txn("/q", "text/plain", b"plain");
    txn.query = format!("u=flag%7Burl_decoded_ok%7D&b={b64}&h={hex_flag}");
    let index = build_index(Vec::new(), Vec::new());
    let hits = search_clues_decoded(&index, &[txn], r"flag\{[^}]+\}", 20).unwrap();
    let matched: Vec<&str> = hits.iter().map(|h| h.matched.as_str()).collect();
    assert!(
        matched.contains(&"flag{url_decoded_ok}"),
        "matched={matched:?}"
    );
    assert!(
        matched.contains(&"flag{b64_decoded_ok}"),
        "matched={matched:?}"
    );
    assert!(
        matched.contains(&"flag{hex_decoded_ok}"),
        "matched={matched:?}"
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn raw_stream_flag_clue_reports_actual_packet_index() {
    let client = [10, 4, 0, 1];
    let server = [10, 4, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 1, b"hello "),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 7, b"flag{exact_pkt_1}\n"),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(0, client, server, 42000, 9999, None, 2)],
    );
    let clues = find_default_clues(&index, &[], 16);
    assert!(
        clues
            .iter()
            .any(|c| c.matched == "flag{exact_pkt_1}" && c.frame_number == Some(2)),
        "clues={clues:?}"
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn carve_polyglot_children_with_base_id_avoids_collisions() {
    let gif = minimal_gif();
    let mut combined = gif.clone();
    combined.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00dummyzipdata");
    let mut parent = sample_artifact(&combined);
    parent.filename = "img.gif".to_string();
    parent.tail_offset = Some(gif.len());
    let children = carve_polyglot_children_with_base_id(&parent, 100);
    assert!(!children.is_empty());
    assert_eq!(children[0].id, 100);
}

#[test]
fn http_body_prose_mentioning_http_1_1_is_not_falsely_split() {
    let client = [10, 5, 0, 1];
    let server = [10, 5, 0, 2];
    let req = b"GET /doc HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nline1\r\nHTTP/1.1 200 is mentioned in prose without headers\r\nline3";
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 43000, 80, 1, req),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 10,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 43000, 1, resp),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(
            0,
            client,
            server,
            43000,
            80,
            Some("HTTP"),
            2,
        )],
    );
    let txns = extract_http_transactions(&index, 4096);
    assert_eq!(txns.len(), 1);
    let body = String::from_utf8_lossy(&txns[0].resp_body);
    assert!(body.contains("line3"), "body was falsely truncated: {body}");
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn extracted_artifact_json_omits_data_and_keeps_content_retained() {
    let mut art = sample_artifact(b"BINARYDATA");
    art.content_retained = true;
    let val = serde_json::to_value(&art).expect("serialize artifact");
    assert_eq!(val.get("content_retained"), Some(&serde_json::json!(true)));
    assert!(
        val.get("data").is_none(),
        "data must be skipped in JSON: {val}"
    );

    art.data.clear();
    art.truncated = true;
    art.content_retained = false;
    let json = serde_json::to_string(&art).expect("serialize dropped artifact");
    assert!(json.contains("\"content_retained\":false"), "json={json}");
    assert!(!json.contains("\"data\""), "json={json}");

    let roundtrip: ExtractedArtifact =
        serde_json::from_str(&json).expect("deserialize JSON without data field");
    assert!(!roundtrip.content_retained);
    assert!(roundtrip.data.is_empty());
}

#[test]
fn ftp_control_merged_retransmit_does_not_duplicate_or_misalign() {
    let client = [10, 12, 0, 1];
    let server = [10, 12, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                45000,
                1,
                b"227 Entering Passive Mode (10,12,0,2,195,80)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 45000, 21, 10, b"RETR a.txt\r\n"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 15,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 45000, 21, 22, b"RETR b.txt\r\n"),
        },
        // Merged retransmission spanning both commands (seq=10, len=24)
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 18,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                client,
                server,
                45000,
                21,
                10,
                b"RETR a.txt\r\nRETR b.txt\r\n",
            ),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50000, 45001, 1, b"DATA-ONE"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 30,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                45000,
                50,
                b"227 Entering Passive Mode (10,12,0,2,195,81)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 2,
            is_b2a: false,
            ts_rel_us: 40,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50001, 45002, 1, b"DATA-TWO"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 50,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                45000,
                100,
                b"227 Entering Passive Mode (10,12,0,2,195,82)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 3,
            is_b2a: false,
            ts_rel_us: 60,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50002, 45003, 1, b"DATA-THREE"),
        },
    ];
    let streams = vec![
        stream_summary(0, client, server, 45000, 21, Some("FTP"), 6),
        stream_summary(1, server, client, 50000, 45001, None, 1),
        stream_summary(2, server, client, 50001, 45002, None, 1),
        stream_summary(3, server, client, 50002, 45003, None, 1),
    ];
    let index = build_index(frames, streams);
    let artifacts = extract_artifacts(&index, &[], 4096);
    let summary: Vec<(&str, &[u8])> = artifacts
        .iter()
        .map(|a| (a.filename.as_str(), a.data.as_slice()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("a.txt", b"DATA-ONE".as_slice()),
            ("b.txt", b"DATA-TWO".as_slice())
        ]
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn ftp_control_out_of_order_commands_keep_sequence_order() {
    let client = [10, 13, 0, 1];
    let server = [10, 13, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                46000,
                1,
                b"227 Entering Passive Mode (10,13,0,2,195,80)\r\n",
            ),
        },
        // Out of order: seq=22 arrives before seq=10
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 46000, 21, 22, b"RETR b.txt\r\n"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 15,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 46000, 21, 10, b"RETR a.txt\r\n"),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50000, 46001, 1, b"FIRST-A"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 30,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                46000,
                50,
                b"227 Entering Passive Mode (10,13,0,2,195,81)\r\n",
            ),
        },
        FrameSpec {
            stream_id: 2,
            is_b2a: false,
            ts_rel_us: 40,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50001, 46002, 1, b"SECOND-B"),
        },
    ];
    let streams = vec![
        stream_summary(0, client, server, 46000, 21, Some("FTP"), 4),
        stream_summary(1, server, client, 50000, 46001, None, 1),
        stream_summary(2, server, client, 50001, 46002, None, 1),
    ];
    let index = build_index(frames, streams);
    let artifacts = extract_artifacts(&index, &[], 4096);
    let summary: Vec<(&str, &[u8])> = artifacts
        .iter()
        .map(|a| (a.filename.as_str(), a.data.as_slice()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("a.txt", b"FIRST-A".as_slice()),
            ("b.txt", b"SECOND-B".as_slice())
        ]
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn raw_stream_flag_spanning_two_tcp_segments_reports_1based_start_frame() {
    let client = [10, 14, 0, 1];
    let server = [10, 14, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 1, b"pad:"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 5, b"flag{split_"),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 16, b"across_segs}\n"),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(0, client, server, 42000, 9999, None, 3)],
    );
    let default_hits = find_default_clues(&index, &[], 16);
    assert!(
        default_hits
            .iter()
            .any(|c| c.matched == "flag{split_across_segs}" && c.frame_number == Some(2)),
        "default_hits={default_hits:?}"
    );
    let regex_hits = search_clues(&index, &[], r"flag\{[^}]+\}", 16).unwrap();
    assert!(
        regex_hits
            .iter()
            .any(|c| c.matched == "flag{split_across_segs}" && c.frame_number == Some(2)),
        "regex_hits={regex_hits:?}"
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn standalone_php_text_plain_response_extracted_without_embedded_magic() {
    let body = b"<?php echo 1; ?>\n<?php echo 2; ?>";
    let txn = http_txn("/shell", "text/plain", body);
    let index = build_index(vec![], vec![]);
    let artifacts = extract_artifacts(&index, &[txn], 4096);
    assert_eq!(artifacts.len(), 1);
    assert!(
        !artifacts[0].risks.contains(&ArtifactRisk::EmbeddedMagic),
        "risks={:?}",
        artifacts[0].risks
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn http_per_body_max_cap_sets_truncated_flag() {
    let client = [10, 15, 0, 1];
    let server = [10, 15, 0, 2];
    let req = b"GET /big HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n0123456789012345678901234567890123456789";
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 44000, 80, 1, req),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 10,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 44000, 1, resp),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(
            0,
            client,
            server,
            44000,
            80,
            Some("HTTP"),
            2,
        )],
    );
    let txns = extract_http_transactions_budgeted(&index, 12, 1024 * 1024);
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].resp_body.len(), 12);
    assert!(txns[0].resp_body_truncated);
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn search_clues_cancellable_stops_when_flag_set() {
    let index = build_index(vec![], vec![]);
    let txn = http_txn("/secret", "text/plain", b"flag{should_not_return}");
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let default_hits =
        find_default_clues_cancellable(&index, std::slice::from_ref(&txn), 16, Some(&cancel));
    assert!(default_hits.is_empty());
    let regex_hits = search_clues_cancellable(&index, &[txn], r"flag\{[^}]+\}", 16, Some(&cancel))
        .expect("cancel returns ok");
    assert!(regex_hits.is_empty());
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn search_clues_decoded_finds_base64_in_http_header_and_raw_stream() {
    use base64::Engine as _;
    let hdr_b64 = base64::engine::general_purpose::STANDARD.encode(b"flag{hdr_decoded_ok}");
    let raw_b64 = base64::engine::general_purpose::STANDARD.encode(b"flag{raw_decoded_ok}");
    let client = [10, 16, 0, 1];
    let server = [10, 16, 0, 2];
    let frames = vec![FrameSpec {
        stream_id: 0,
        is_b2a: false,
        ts_rel_us: 0,
        flags: proto::TCP,
        bytes: tcp_frame(client, server, 42000, 9999, 1, raw_b64.as_bytes()),
    }];
    let index = build_index(
        frames,
        vec![stream_summary(0, client, server, 42000, 9999, None, 1)],
    );
    let mut txn = http_txn("/hdr", "text/plain", b"plain");
    txn.stream_id = 99;
    txn.request_frame = Some(0);
    txn.req_headers.push(("X-Token".to_string(), hdr_b64));
    let hits = search_clues_decoded(&index, &[txn], r"flag\{[^}]+\}", 16).unwrap();
    assert!(
        hits.iter()
            .any(|h| h.matched == "flag{hdr_decoded_ok}" && h.frame_number == Some(1)),
        "hits={hits:?}"
    );
    assert!(
        hits.iter()
            .any(|h| h.matched == "flag{raw_decoded_ok}" && h.frame_number == Some(1)),
        "hits={hits:?}"
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn chunked_response_missing_terminal_chunk_marks_truncated() {
    let client = [10, 17, 0, 1];
    let server = [10, 17, 0, 2];
    let req = b"GET /chunk HTTP/1.1\r\nHost: a.test\r\n\r\n";
    // Missing terminal `0\r\n\r\n`
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(client, server, 44001, 80, 1, req),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 10,
            flags: proto::TCP | proto::HTTP,
            bytes: tcp_frame(server, client, 80, 44001, 1, resp),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(
            0,
            client,
            server,
            44001,
            80,
            Some("HTTP"),
            2,
        )],
    );
    let txns = extract_http_transactions_budgeted(&index, 4096, 1024 * 1024);
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].resp_body, b"hello");
    assert!(txns[0].resp_body_truncated);
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn ftp_gap_chunk_discards_unterminated_partial_command() {
    let client = [10, 18, 0, 1];
    let server = [10, 18, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: true,
            ts_rel_us: 0,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(
                server,
                client,
                21,
                47000,
                1,
                b"227 Entering Passive Mode (10,18,0,2,195,80)\r\n",
            ),
        },
        // Partial command with 1-byte sequence gap before second segment
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 47000, 21, 10, b"RETR a."),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 15,
            flags: proto::TCP | proto::FTP,
            bytes: tcp_frame(client, server, 47000, 21, 18, b"txt\r\n"),
        },
        FrameSpec {
            stream_id: 1,
            is_b2a: false,
            ts_rel_us: 20,
            flags: proto::TCP,
            bytes: tcp_frame(server, client, 50000, 47001, 1, b"PAYLOAD"),
        },
    ];
    let index = build_index(
        frames,
        vec![
            stream_summary(0, client, server, 47000, 21, Some("FTP"), 3),
            stream_summary(1, server, client, 50000, 47001, None, 1),
        ],
    );
    let artifacts = extract_artifacts(&index, &[], 4096);
    assert!(
        artifacts.is_empty(),
        "gap-truncated command should not produce partial artifact: {:?}",
        artifacts.iter().map(|a| &a.filename).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_file(&index.path);
}

#[test]
fn search_clues_decoded_raw_stream_maps_actual_1based_frame() {
    use base64::Engine as _;
    let raw_b64 = base64::engine::general_purpose::STANDARD.encode(b"flag{pkt2_b64_ok}");
    let client = [10, 19, 0, 1];
    let server = [10, 19, 0, 2];
    let frames = vec![
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 0,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 1, b"banner "),
        },
        FrameSpec {
            stream_id: 0,
            is_b2a: false,
            ts_rel_us: 10,
            flags: proto::TCP,
            bytes: tcp_frame(client, server, 42000, 9999, 8, raw_b64.as_bytes()),
        },
    ];
    let index = build_index(
        frames,
        vec![stream_summary(0, client, server, 42000, 9999, None, 2)],
    );
    let hits = search_clues_decoded(&index, &[], r"flag\{[^}]+\}", 16).unwrap();
    assert!(
        hits.iter()
            .any(|h| h.matched == "flag{pkt2_b64_ok}" && h.frame_number == Some(2)),
        "hits={hits:?}"
    );
    let _ = std::fs::remove_file(&index.path);
}
