use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;

use crate::extract::*;
use crate::filter::filter_packets;
use crate::http::*;
use crate::model::*;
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
    let mut encoder =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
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
    assert!(artifacts
        .iter()
        .any(|a| a.source == ArtifactSource::HttpUpload && a.filename == "a.png"));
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
    streams.push(stream_summary(0, client, server, 41000, 80, Some("HTTP"), 2));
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
    streams.push(stream_summary(1, client, server, 41001, 80, Some("HTTP"), 2));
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
    let jpg_art = artifacts.iter().find(|a| a.filename == "photo.jpg").unwrap();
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
    assert!(clues
        .iter()
        .any(|c| c.kind == ClueKind::Credential && c.matched == "USER alice"));
    assert!(clues
        .iter()
        .any(|c| c.kind == ClueKind::Credential && c.matched == "PASS s3cr3t"));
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
        data: b"hello".to_vec(),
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
    let mut perms = std::fs::metadata(&qpath).unwrap().permissions();
    perms.set_readonly(false);
    let _ = std::fs::set_permissions(&qpath, perms);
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
    };
    let hits = find_default_clues(&index, std::slice::from_ref(&txn), 64);
    assert!(hits
        .iter()
        .any(|h| h.kind == ClueKind::Flag && h.matched == "flag{unit_test_flag}"));
    assert!(hits
        .iter()
        .any(|h| h.kind == ClueKind::Credential && h.matched == "alice:secret"));
    assert!(hits
        .iter()
        .any(|h| h.kind == ClueKind::Credential && h.matched.contains("hunter2")));
    assert!(hits
        .iter()
        .any(|h| h.kind == ClueKind::UploadFilename && h.matched == "shell.php"));

    let regex_hits = search_clues(&index, std::slice::from_ref(&txn), r"flag\{[^}]+\}", 8)
        .unwrap();
    assert!(regex_hits.iter().any(|h| h.matched == "flag{unit_test_flag}"));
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
        streams: vec![stream_summary(0, [10, 9, 0, 1], [10, 9, 0, 2], 5555, 80, None, 2)],
        meta: std::collections::HashMap::new(),
        secrets: Vec::new(),
        stats: CaptureStats::default(),
    };
    assert_eq!(
        filter_packets(&index, "frame.time_relative >= 10.5 && frame.time_relative <= 25.0")
            .unwrap(),
        vec![1]
    );
    assert_eq!(filter_packets(&index, "frame.time_relative == 5.0").unwrap(), vec![0]);
    assert_eq!(filter_packets(&index, "frame.time_relative > 5.0").unwrap(), vec![1]);
    assert_eq!(filter_packets(&index, "frame.time_relative != 5.0").unwrap(), vec![1]);
    let _ = std::fs::remove_file(&path);
}
