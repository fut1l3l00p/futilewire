use super::snapshot::build_snapshot;
use super::*;
use crate::extract::{ArtifactRisk, ArtifactSource};
use crate::intel::{AttackMapping, StorylineEvent, StorylineStage};
use crate::model::{CaptureFormat, CaptureStats};
use crate::web_audit::{Severity, WebVulnCategory};
use crate::webshell::{WebshellConfidence, WebshellFamily};
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "futilewire_evidence_{label}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create test dir");
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dummy_index(path: PathBuf) -> CaptureIndex {
    CaptureIndex {
        path,
        format: CaptureFormat::Pcap,
        base_ts_us: 0,
        packets: Vec::new(),
        dir_b2a: Vec::new(),
        streams: Vec::new(),
        meta: HashMap::new(),
        secrets: Vec::new(),
        stats: CaptureStats {
            file_size: 24,
            packet_count: 1,
            ..Default::default()
        },
        stream_packets: Vec::new(),
        ts_missing: Vec::new(),
        reassembled_frags: HashMap::new(),
        non_stream_endpoints: HashMap::new(),
        tcp_flags_per_pkt: Vec::new(),
        btsnoop_datalink: 0,
        btsnoop_flags: Vec::new(),
        max_global_bytes: 1024 * 1024,
        capture_identity: None,
    }
}

#[test]
fn csv_neutralizes_all_formula_prefixes() {
    assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
    assert_eq!(csv_field("+1+2"), "\"'+1+2\"");
    assert_eq!(csv_field("-1"), "\"'-1\"");
    assert_eq!(csv_field("@SUM(A1)"), "\"'@SUM(A1)\"");
    assert_eq!(csv_field("\t=1"), "\"'\t=1\"");
    assert_eq!(csv_field("\r=1"), "\"'\r'=1\"");
    assert_eq!(csv_field("  =1"), "\"'  =1\"");
    assert_eq!(csv_field("\n=1"), "\"'\n'=1\"");
    assert_eq!(csv_field("\x0b=1"), "\"'\x0b=1\"");
    assert_eq!(csv_field("\u{00a0}=1"), "\"'\u{00a0}=1\"");
    assert_eq!(csv_field("\u{3000}=1"), "\"'\u{3000}=1\"");
    assert_eq!(csv_field("\u{feff}=1"), "\"'\u{feff}=1\"");
    assert_eq!(csv_field("\u{200b}=1"), "\"'\u{200b}=1\"");
    assert_eq!(csv_field("ok\n=1+1"), "\"ok\n'=1+1\"");
    assert_eq!(csv_field("ok\r\n=1+1"), "\"ok\r\n'=1+1\"");
    assert_eq!(csv_field("ok\n  =1+1"), "\"ok\n'  =1+1\"");
    assert_eq!(csv_field("ok\nnormal"), "\"ok\nnormal\"");
    assert_eq!(csv_field("normal"), "normal");
    assert_eq!(csv_field("a,\"b\""), "\"a,\"\"b\"\"\"");
}

#[test]
fn html_escapes_xss_payloads() {
    let escaped = escape_html("<script>alert(1)</script> \"x\" 'y' & z");
    assert!(!escaped.contains("<script>"));
    assert!(escaped.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(escaped.contains("&quot;x&quot;"));
    assert!(escaped.contains("&#x27;y&#x27;"));
    assert!(escaped.contains("&amp;"));
}

#[test]
fn redactor_maps_consistently_without_mangling_versions_or_attack_ids() {
    let mut r = Redactor::new();
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";
    let txt = format!(
        "v0.3.0 TA0001 T1190 src=192.0.2.10 dst=2001:db8::42 host=evil.example.org mail=alice@example.org Authorization: Bearer {jwt}\nCookie: sid=supersecret99\npassword=hunter2"
    );
    let out = r.redact_text(&txt);
    assert!(out.contains("0.3.0"), "version must not be mangled: {out}");
    assert!(
        out.contains("TA0001"),
        "tactic ID must not be mangled: {out}"
    );
    assert!(
        out.contains("T1190"),
        "technique ID must not be mangled: {out}"
    );
    assert!(!out.contains("192.0.2.10"));
    assert!(!out.contains("2001:db8::42"));
    assert!(!out.contains("evil.example.org"));
    assert!(!out.contains("alice@example.org"));
    assert!(!out.contains(jwt));
    assert!(!out.contains("supersecret99"));
    assert!(!out.contains("hunter2"));
    // Re-running yields identical placeholders.
    assert_eq!(r.redact_text("192.0.2.10"), "IPv4-001");
    assert_eq!(r.redact_text("2001:db8::42"), "IPv6-001");
    assert_eq!(r.redact_text("evil.example.org"), "HOST-001");
    assert_eq!(r.redact_text("alice@example.org"), "EMAIL-001");
    // Timestamps must not be misidentified as IPv6.
    assert_eq!(
        r.redact_text("2026-12-26T00:52:26Z"),
        "2026-12-26T00:52:26Z"
    );
    assert_eq!(r.redact_text("12:34:56"), "12:34:56");
}

#[test]
fn evidence_bundle_writes_all_files_checksums_and_redacts_consistently() {
    let cap_dir = TestDir::new("cap");
    let parent_out = TestDir::new("out_parent");
    let cap_path = cap_dir.0.join("secret_alice.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.abcdef123456";
    let web_findings = vec![WebFinding {
        stream_id: 1,
        frame_number: Some(2),
        method: "GET".to_string(),
        path: "/search?password=pw123&q=<script>alert(1)</script>".to_string(),
        status: Some(200),
        location: "=cmd|' /C calc'!A0".to_string(),
        category: WebVulnCategory::Sqli,
        severity: Severity::High,
        rule: "SQLi UNION SELECT".to_string(),
        raw_excerpt: format!("Authorization: Bearer {jwt}"),
        decoded_excerpt: "admin@corp.example from 198.51.100.7 and 2001:db8::99".to_string(),
        decode_chain: Vec::new(),
    }];
    let webshell_findings = vec![WebshellFinding {
        stream_id: 2,
        frame_number: Some(5),
        host: "shell.evil.test".to_string(),
        method: "POST".to_string(),
        path: "/a.php".to_string(),
        status: Some(200),
        family: WebshellFamily::Behinder,
        variant: "Behinder v3".to_string(),
        confidence: WebshellConfidence::High,
        cipher: "AES-128-ECB".to_string(),
        matched_key: Some("rebeyond_secret".to_string()),
        indicators: vec!["Cookie: PHPSESSID=xyz789".to_string()],
        request_preview: String::new(),
        response_preview: String::new(),
        decrypted_request: Some("whoami".to_string()),
        decrypted_response: None,
        entropy_req: 7.5,
        entropy_resp: 7.2,
        truncated: false,
    }];
    let artifacts = vec![ExtractedArtifact {
        id: 0,
        parent_id: None,
        stream_id: 1,
        source: ArtifactSource::HttpResponse,
        filename: "payload.bin".to_string(),
        declared_mime: "application/octet-stream".to_string(),
        detected_mime: "application/octet-stream".to_string(),
        detected_ext: "bin".to_string(),
        size: 16,
        sha256: "deadbeef".repeat(8),
        md5: "cafebabe".repeat(4),
        entropy: 3.1,
        risks: vec![ArtifactRisk::HighEntropy],
        notes: Vec::new(),
        tail_offset: None,
        truncated: false,
        content_retained: true,
        data: b"RAW_SECRET_BYTES".to_vec(),
    }];
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "报告摘要 v0.3.0 涉及 198.51.100.7 与 shell.evil.test".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: vec![StorylineEvent {
            id: 1,
            stage: StorylineStage::InitialAccess,
            severity: Severity::High,
            title: "<script>alert(1)</script> 198.51.100.7".to_string(),
            detail: format!("=1+1 mail=admin@corp.example Authorization: Bearer {jwt}"),
            src_ip: Some("198.51.100.7".to_string()),
            dst_ip: Some("2001:db8::99".to_string()),
            stream_id: Some(1),
            frame_number: Some(2),
            ts_rel_ms: Some(100),
            source_module: "web_audit".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "初始访问 (Initial Access)".to_string(),
                tactic_id: "TA0001".to_string(),
                technique_id: "T1190".to_string(),
                technique_name: "利用面向公众的应用".to_string(),
                confidence: "高".to_string(),
                evidence: "SQLi 198.51.100.7".to_string(),
            }],
        }],
        total_events: 1,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let intel = IntelReport::default();
    let tls = TlsSummary::default();
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: Some("ip.addr == 198.51.100.7"),
        matched_packets: Some(1),
        matched_frames: None,
        storyline: &storyline,
        intel: &intel,
        web_findings: &web_findings,
        webshell_findings: &webshell_findings,
        tunnel_findings: &[],
        artifacts: &artifacts,
        tls_summary: &tls,
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &["diagnostic ok".to_string()],
    };
    let out_dir = parent_out.0.join("bundle");
    let opts = EvidenceBundleOptions {
        redact: true,
        redaction_config: None,
        bundle_version: "1.0".to_string(),
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
    };

    let rep = export_evidence_bundle(&input, &out_dir, &opts).unwrap();
    assert!(rep.redacted);
    assert_eq!(rep.files.len(), 6);

    // Verify SHA256SUMS.txt matches every listed file.
    let sums = std::fs::read_to_string(&rep.sha256sums_path).unwrap();
    let mut checked = 0usize;
    for line in sums.lines() {
        let (expected_hex, fname) = line.split_once("  ").expect("sha256 format");
        let actual = sha256_file_hex(&out_dir.join(fname)).unwrap();
        assert_eq!(actual, expected_hex, "hash mismatch for {fname}");
        checked += 1;
    }
    assert_eq!(checked, 5);

    let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
    let json = std::fs::read_to_string(out_dir.join("report.json")).unwrap();
    let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
    let alerts_csv = std::fs::read_to_string(out_dir.join("alerts.csv")).unwrap();
    let sl_csv = std::fs::read_to_string(out_dir.join("storyline.csv")).unwrap();

    // HTML security invariants
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("href=\"http"));
    assert!(!html.contains("src=\"http"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // Zero raw secrets / raw artifact payloads / raw sensitive identifiers across ALL files
    for (name, content) in [
        ("html", &html),
        ("json", &json),
        ("md", &md),
        ("alerts.csv", &alerts_csv),
        ("storyline.csv", &sl_csv),
    ] {
        for forbidden in [
            "198.51.100.7",
            "2001:db8::99",
            "shell.evil.test",
            "admin@corp.example",
            "pw123",
            "rebeyond_secret",
            "RAW_SECRET_BYTES",
            "secret_alice.pcap",
            jwt,
        ] {
            assert!(
                !content.contains(forbidden),
                "leaked `{forbidden}` in {name}"
            );
        }
        assert!(content.contains("IPv4-001"), "missing IPv4-001 in {name}");
        assert!(content.contains("TA0001"), "missing TA0001 in {name}");
        assert!(content.contains("T1190"), "missing T1190 in {name}");
    }
    assert!(json.contains("\"capture_file\": \"[CAPTURE_FILE]\""));
    assert!(json.contains("0.3.0"));
    assert!(alerts_csv.contains("\"'=cmd|' /C calc'!A0\""));
    assert!(sl_csv.contains("'=1+1"));

    // Refuse existing directory
    assert!(export_evidence_bundle(&input, &out_dir, &opts).is_err());
    // Refuse capture directory tree
    let inside = cap_dir.0.join("bundle_inside");
    assert!(export_evidence_bundle(&input, &inside, &opts).is_err());
    assert!(!inside.exists());
}

#[test]
fn build_storyline_webshell_matched_key_redacts_consistently_across_all_files() {
    let cap_dir = TestDir::new("ws_key_cap");
    let parent_out = TestDir::new("ws_key_out");
    let cap_path = cap_dir.0.join("ws_sample.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let intel = IntelReport::default();
    let tls = TlsSummary::default();
    let raw_key = "rebeyond_k3y_z9x8";
    let webshell_findings = vec![WebshellFinding {
        stream_id: 7,
        frame_number: Some(3),
        host: "shell.example.sh".to_string(),
        method: "POST".to_string(),
        path: "/shell.php".to_string(),
        status: Some(200),
        family: WebshellFamily::Behinder,
        variant: "Behinder v3".to_string(),
        confidence: WebshellConfidence::Confirmed,
        cipher: "AES-128-ECB".to_string(),
        matched_key: Some(raw_key.to_string()),
        indicators: Vec::new(),
        request_preview: String::new(),
        response_preview: String::new(),
        decrypted_request: Some("whoami".to_string()),
        decrypted_response: None,
        entropy_req: 7.4,
        entropy_resp: 7.1,
        truncated: false,
    }];
    let storyline = crate::intel::build_storyline(
        cap_path.display().to_string(),
        &idx,
        &intel,
        &[],
        &webshell_findings,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
    );
    assert!(
        storyline
            .events
            .iter()
            .any(|e| e.detail.contains(&format!("密钥={raw_key}"))),
        "expected raw key in unredacted storyline event"
    );
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &intel,
        web_findings: &[],
        webshell_findings: &webshell_findings,
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &tls,
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[],
    };
    let out_dir = parent_out.0.join("bundle");
    let opts = EvidenceBundleOptions {
        redact: true,
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        ..EvidenceBundleOptions::default()
    };
    export_evidence_bundle(&input, &out_dir, &opts).unwrap();

    let alerts_csv = std::fs::read_to_string(out_dir.join("alerts.csv")).unwrap();
    let sl_csv = std::fs::read_to_string(out_dir.join("storyline.csv")).unwrap();
    for name in [
        "report.html",
        "report.json",
        "report.md",
        "alerts.csv",
        "storyline.csv",
    ] {
        let content = std::fs::read_to_string(out_dir.join(name)).unwrap();
        assert!(!content.contains(raw_key), "leaked raw key in {name}");
        let expected = if name == "report.md" {
            r"\[REDACTED-SECRET-001\]"
        } else {
            "[REDACTED-SECRET-001]"
        };
        assert!(
            content.contains(expected),
            "missing shared placeholder in {name}"
        );
    }
    assert!(alerts_csv.contains("密钥=[REDACTED-SECRET-001]"));
    assert!(sl_csv.contains("密钥=[REDACTED-SECRET-001]"));
}

#[test]
fn redactor_handles_json_and_escaped_json_secrets() {
    let mut r = Redactor::new();
    let raw = r#"{"password":"json_pw_1","api_key":"ak_live_2","X-API-Key":"xak_3"} {\"token\":\"esc_tok_4\",\"client_secret\":\"esc_sec_5\"} {'secret':'sq_sec_6'} 口令=zh_pw_1 密码=zh_pw_2 令牌=zh_tok_3 凭据=zh_cred_4 密钥=zh_key_5"#;
    let out = r.redact_text(raw);
    for secret in [
        "json_pw_1",
        "ak_live_2",
        "xak_3",
        "esc_tok_4",
        "esc_sec_5",
        "sq_sec_6",
        "zh_pw_1",
        "zh_pw_2",
        "zh_tok_3",
        "zh_cred_4",
        "zh_key_5",
    ] {
        assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
    }
    assert!(
        out.contains(r#"{"password":"[REDACTED-SECRET-"#),
        "json structure broken: {out}"
    );
    assert!(
        out.contains(r#"\"token\":\"[REDACTED-SECRET-"#),
        "escaped json structure broken: {out}"
    );
    assert!(
        out.contains(r#"{'secret':'[REDACTED-SECRET-"#),
        "single-quoted json structure broken: {out}"
    );
    // Also verify escaped quotes inside JSON values do not leak the tail.
    let escaped_val = r#"{"password":"part1\"part2"}"#;
    let out2 = r.redact_text(escaped_val);
    assert!(
        !out2.contains("part1") && !out2.contains("part2"),
        "leaked in {out2}"
    );
    assert!(out2.starts_with(r#"{"password":"[REDACTED-SECRET-"#) && out2.ends_with(r#""}"#));
}

#[test]
fn redactor_redacts_active_tlds_consistently() {
    let mut r = Redactor::new();
    for domain in [
        "c2.evil.sh",
        "drop.example.zip",
        "notes.evil.md",
        "api.evil.rs",
        "cmd.evil.py",
    ] {
        let exact = r.redact_host_exact(domain);
        let inline = r.redact_text(&format!("beacon -> {domain}/cb"));
        assert!(
            exact.starts_with("HOST-"),
            "expected HOST- placeholder for {domain}, got {exact}"
        );
        assert!(
            !inline.contains(domain),
            "leaked {domain} in inline text: {inline}"
        );
        assert!(
            inline.contains(&exact),
            "expected {exact} in inline text for {domain}: {inline}"
        );
    }
    let preserved = "v0.3.0 T1505.003 file=payload.bin path=/a.php cap=capture.pcap";
    assert_eq!(r.redact_text(preserved), preserved);
}

#[test]
fn redactor_handles_ipv6_mapped_and_compressed_consistently() {
    let mut r = Redactor::new();
    let mapped1 = r.redact_host_exact("::ffff:192.0.2.1");
    let mapped2 = r.redact_host_exact("::ffff:198.51.100.10");
    let prefix1 = r.redact_host_exact("2001:db8::");
    let link_local = r.redact_host_exact("fe80::");
    let unspec = r.redact_host_exact("::");

    let txt = "a=::ffff:192.0.2.1 b=::ffff:198.51.100.10 c=2001:db8:: d=fe80::/10 e=:: f=2001:db8::/32 g=2001:db8::.";
    let out = r.redact_text(txt);
    assert_eq!(
        out,
        format!(
            "a={mapped1} b={mapped2} c={prefix1} d={link_local}/10 e={unspec} f={prefix1}/32 g={prefix1}."
        )
    );
    assert!(!out.contains("IPv4-"));
    assert!(!out.contains("::ffff:"));
    // Non-IPv6 tokens remain unmangled.
    let benign = "std::net::Ipv6Addr 12:34:56 2026-12-26T00:52:26Z";
    assert_eq!(r.redact_text(benign), benign);
}

#[test]
fn redactor_scrubs_capture_paths_and_os_user_homes() {
    let cap_dir = TestDir::new("path_scrub_cap");
    let parent_out = TestDir::new("path_scrub_out");
    let cap_path = cap_dir.0.join("secret_case_bob.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let cap_fwd = cap_path.display().to_string().replace('\\', "/");
    let cap_bwd = cap_path.display().to_string().replace('/', "\\");
    let diag = format!(
        "src={cap_fwd} win={cap_bwd} file=secret_case_bob.pcap u1=C:\\Users\\alice\\Downloads\\a.pcap u2=C:/Users/alice/docs u3=/home/bob/work u4=/Users/carol/tmp"
    );
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: diag.clone(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: Vec::new(),
        total_events: 0,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[diag],
    };
    let out_dir = parent_out.0.join("bundle");
    let opts = EvidenceBundleOptions {
        redact: true,
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        ..EvidenceBundleOptions::default()
    };
    export_evidence_bundle(&input, &out_dir, &opts).unwrap();
    for name in ["report.html", "report.json", "report.md"] {
        let content = std::fs::read_to_string(out_dir.join(name)).unwrap();
        for leaked in [
            "secret_case_bob.pcap",
            r"C:\Users\alice",
            "C:/Users/alice",
            "/home/bob",
            "/Users/carol",
        ] {
            assert!(!content.contains(leaked), "leaked `{leaked}` in {name}");
        }
        let (cap_tok, user_tok) = if name == "report.md" {
            (r"\[CAPTURE\_FILE\]", r"\[USER\]")
        } else {
            ("[CAPTURE_FILE]", "[USER]")
        };
        assert!(content.contains(cap_tok));
        assert!(content.contains(user_tok));
    }
}

#[test]
fn redactor_scrubs_capture_paths_case_insensitively() {
    let mut r = Redactor::new();
    let cap_path = Path::new(r"C:\Users\Alice\Case_Bob.pcap");
    assert_eq!(r.redact_capture_path(cap_path), "[CAPTURE_FILE]");

    let out = r.redact_text(
        r"lower=c:\users\alice\case_bob.pcap fwd=c:/users/alice/case_bob.pcap upper=CASE_BOB.PCAP mixed=CaSe_BoB.PcAp",
    );
    assert_eq!(
        out,
        "lower=[CAPTURE_FILE] fwd=[CAPTURE_FILE] upper=[CAPTURE_FILE] mixed=[CAPTURE_FILE]"
    );

    // Literal overlapping `[CAPTURE_FILE]` text must not corrupt the inserted placeholder.
    let mut r2 = Redactor::new();
    assert_eq!(
        r2.redact_capture_path(Path::new("/tmp/capture")),
        "[CAPTURE_FILE]"
    );
    assert_eq!(r2.redact_text("src=/tmp/CAPTURE"), "src=[CAPTURE_FILE]");
}

#[test]
fn render_markdown_and_html_show_uncounted_when_matched_packets_is_none() {
    let cap_dir = TestDir::new("uncounted_cap");
    let parent_out = TestDir::new("uncounted_out");
    let cap_path = cap_dir.0.join("cap.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "ok".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: Vec::new(),
        total_events: 0,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: Some("tcp.port == 80"),
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[],
    };
    let out_dir = parent_out.0.join("bundle");
    export_evidence_bundle(&input, &out_dir, &EvidenceBundleOptions::default()).unwrap();
    let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
    let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
    assert!(md.contains("未统计"), "md missing 未统计: {md}");
    assert!(!md.contains("命中 0 包"), "md wrongly showed 0: {md}");
    assert!(html.contains("未统计"), "html missing 未统计: {html}");
    assert!(!html.contains("命中 0 包"), "html wrongly showed 0: {html}");
}

#[test]
fn evidence_bundle_refuses_index_path_capture_tree() {
    let index_dir = TestDir::new("dual_idx");
    let evidence_dir = TestDir::new("dual_ev");
    let index_cap = index_dir.0.join("temp_copy.pcap");
    let evidence_cap = evidence_dir.0.join("orig.pcap");
    std::fs::write(&index_cap, b"dummy").unwrap();
    std::fs::write(&evidence_cap, b"dummy").unwrap();
    let idx = dummy_index(index_cap);
    let storyline = StorylineReport {
        file: evidence_cap.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "ok".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: Vec::new(),
        total_events: 0,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let input = EvidenceInput {
        capture_path: &evidence_cap,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[],
    };
    let inside_index = index_dir.0.join("bundle_in_idx");
    assert!(
        export_evidence_bundle(&input, &inside_index, &EvidenceBundleOptions::default()).is_err()
    );
    assert!(!inside_index.exists());
    let inside_ev = evidence_dir.0.join("bundle_in_ev");
    assert!(export_evidence_bundle(&input, &inside_ev, &EvidenceBundleOptions::default()).is_err());
    assert!(!inside_ev.exists());
}

#[test]
fn evidence_bundle_redacts_m4_usernames_ips_and_macs() {
    use crate::auth_lateral::{AuthGroup, AuthLateralReport, LateralMovementHint};
    use crate::intel::extend_storyline_with_m4;
    use crate::lan_anomaly::{
        ArpAnomalyEntry, DhcpServerEntry, IcmpRedirectEntry, LanAnomalyReport,
    };

    let cap_dir = TestDir::new("m4_cap");
    let out_root = TestDir::new("m4_out");
    let cap_path = cap_dir.0.join("sample.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let mut storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "ok".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: Vec::new(),
        total_events: 0,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let auth = AuthLateralReport {
        total_events: 18,
        groups: vec![
            AuthGroup {
                src_ip: "10.9.8.7".to_string(),
                dst_ip: "10.9.8.50".to_string(),
                dst_port: 21,
                protocol: "FTP".to_string(),
                username: "sensitive_admin_user".to_string(),
                attempts: 6,
                successes: 1,
                failures: 5,
                is_bruteforce: true,
                compromised_suspected: true,
                first_frame: 1,
                last_frame: 6,
            },
            AuthGroup {
                src_ip: "10.9.8.7".to_string(),
                dst_ip: "10.9.8.51".to_string(),
                dst_port: 23,
                protocol: "Telnet".to_string(),
                username: "USER-admin".to_string(),
                attempts: 6,
                successes: 1,
                failures: 5,
                is_bruteforce: true,
                compromised_suspected: true,
                first_frame: 7,
                last_frame: 12,
            },
            AuthGroup {
                src_ip: "10.9.8.7".to_string(),
                dst_ip: "10.9.8.52".to_string(),
                dst_port: 3306,
                protocol: "MySQL".to_string(),
                username: "q7".to_string(),
                attempts: 6,
                successes: 1,
                failures: 5,
                is_bruteforce: true,
                compromised_suspected: true,
                first_frame: 13,
                last_frame: 18,
            },
        ],
        lateral_hints: vec![LateralMovementHint {
            src_ip: "10.9.8.7".to_string(),
            distinct_target_count: 3,
            targets: vec![
                "10.9.8.50".to_string(),
                "10.9.8.51".to_string(),
                "10.9.8.52".to_string(),
            ],
            ports: vec![21, 23, 3306],
            first_frame: 1,
            last_frame: 18,
            targets_truncated: false,
        }],
        ..Default::default()
    };
    let lan = LanAnomalyReport {
        arp_spoof_count: 1,
        arp_anomalies: vec![ArpAnomalyEntry {
            ip: "10.9.8.1".to_string(),
            macs: vec![
                "AA:BB:CC:DD:EE:01".to_string(),
                "aa:bb:cc:dd:ee:02".to_string(),
            ],
            mac_changes: 1,
            gratuitous_count: 0,
            is_gateway_hint: true,
            is_spoof_suspected: true,
            first_frame: 1,
            last_frame: 2,
        }],
        rogue_dhcp_suspected: true,
        dhcp_servers: vec![DhcpServerEntry {
            server_ip: "10.9.8.1".to_string(),
            server_mac: "aa:bb:cc:dd:ee:01".to_string(),
            offer_count: 1,
            ack_count: 0,
            router_ips: vec!["10.9.8.1".to_string()],
            dns_ips: vec!["10.9.8.53".to_string()],
            first_frame: 3,
            last_frame: 3,
        }],
        icmp_redirects: vec![IcmpRedirectEntry {
            src_ip: "10.9.8.9".to_string(),
            dst_ip: "10.9.8.10".to_string(),
            gateway_ip: "10.9.8.99".to_string(),
            code: 1,
            inner_dst_ip: Some("10.9.8.200".to_string()),
            count: 2,
            first_frame: 20,
            last_frame: 21,
        }],
        ..Default::default()
    };
    extend_storyline_with_m4(&mut storyline, &auth, &lan);
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: Some(&auth),
        lan_anomaly: Some(&lan),
        diagnostics: &[],
    };
    let out_dir = out_root.0.join("bundle");
    let opts = EvidenceBundleOptions {
        redact: true,
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        ..EvidenceBundleOptions::default()
    };
    export_evidence_bundle(&input, &out_dir, &opts).unwrap();
    for fname in [
        "report.json",
        "report.md",
        "report.html",
        "alerts.csv",
        "storyline.csv",
    ] {
        let txt = std::fs::read_to_string(out_dir.join(fname)).unwrap();
        let lower = txt.to_ascii_lowercase();
        for leaked in [
            "sensitive_admin_user",
            "USER-admin",
            "q7",
            "10.9.8.7",
            "10.9.8.50",
            "10.9.8.51",
            "10.9.8.52",
            "10.9.8.1",
            "10.9.8.53",
            "10.9.8.9",
            "10.9.8.10",
            "10.9.8.99",
            "10.9.8.200",
        ] {
            assert!(!txt.contains(leaked), "{fname} leaked {leaked}");
        }
        for leaked_mac in ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"] {
            assert!(!lower.contains(leaked_mac), "{fname} leaked {leaked_mac}");
        }
        if fname != "alerts.csv" {
            for expected in ["USER-001", "USER-002", "USER-003", "MAC-001", "MAC-002"] {
                assert!(txt.contains(expected), "{fname} missing {expected}");
            }
        }
    }
    // Verify lateral_hints, dhcp_servers, and icmp_redirects render in Markdown and HTML.
    let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
    let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
    assert!(md.contains("21,23,3306"), "report.md missing lateral_hints");
    assert!(
        md.contains("DHCP 服务器 IP"),
        "report.md missing dhcp_servers"
    );
    assert!(
        md.contains("ICMP Redirect (code=1)"),
        "report.md missing icmp_redirects"
    );
    assert!(
        html.contains("21,23,3306"),
        "report.html missing lateral_hints"
    );
    assert!(
        html.contains("DHCP 服务器 IP"),
        "report.html missing dhcp_servers"
    );
    assert!(
        html.contains("<th>重定向网关</th>"),
        "report.html missing icmp_redirects"
    );
    // Verify ATT&CK ID preserved cleanly
    assert!(md.contains("TA0001/T1078"));
}

#[test]
fn redactor_handles_spaced_usernames_and_custom_config() {
    let dir = TestDir::new("redact_cfg");
    let cfg_path = dir.0.join("redact.json");
    let cfg_json = serde_json::json!({
        "preserve_domains": ["corp.safe"],
        "preserve_ips": ["10.0.0.1"],
        "extra_literal_secrets": ["InternalProjCode"],
        "extra_regex_patterns": ["TOK-[0-9]{6}"]
    });
    std::fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
    let cfg = load_redaction_config_file(&cfg_path).expect("load redaction config");
    let mut r = Redactor::with_config(&cfg).expect("build redactor");
    let input = r#"username="John Doe" user=Jane Smith, role=admin host=api.corp.safe other=evil.test ip=10.0.0.1 ip2=198.51.100.9 code=InternalProjCode ref=TOK-123456"#;
    let out = r.redact_text(input);
    assert!(
        !out.contains("John Doe"),
        "spaced quoted user leaked: {out}"
    );
    assert!(!out.contains("Jane Smith"), "spaced kv user leaked: {out}");
    assert!(
        !out.contains("InternalProjCode"),
        "literal secret leaked: {out}"
    );
    assert!(!out.contains("TOK-123456"), "regex secret leaked: {out}");
    assert!(
        !out.contains("evil.test"),
        "non-preserved domain leaked: {out}"
    );
    assert!(
        !out.contains("198.51.100.9"),
        "non-preserved ip leaked: {out}"
    );
    assert!(
        out.contains("api.corp.safe"),
        "preserved domain dropped: {out}"
    );
    assert!(out.contains("10.0.0.1"), "preserved ip dropped: {out}");
    assert!(out.contains("USER-001"), "missing USER-001: {out}");
    assert!(out.contains("USER-002"), "missing USER-002: {out}");
    assert!(
        out.contains("role=admin"),
        "trailing kv field mangled: {out}"
    );

    // Reject invalid regex pattern
    let bad_cfg = RedactionConfig {
        extra_regex_patterns: vec!["[unclosed".to_string()],
        ..Default::default()
    };
    assert!(Redactor::with_config(&bad_cfg).is_err());

    // Reject oversized literal list
    let too_many = RedactionConfig {
        extra_literal_secrets: (0..=MAX_REDACTION_LITERALS)
            .map(|i| format!("s{i}"))
            .collect(),
        ..Default::default()
    };
    assert!(Redactor::with_config(&too_many).is_err());
}

#[test]
fn evidence_filter_performs_genuine_derived_filtering() {
    let cap_dir = TestDir::new("filt_cap");
    let out_dir_root = TestDir::new("filt_out");
    let cap_path = cap_dir.0.join("sample.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let mut idx = dummy_index(cap_path.clone());
    idx.packets.push(crate::model::PacketRecord {
        file_offset: 0,
        ts_rel_us: 0,
        caplen: 10,
        origlen: 10,
        stream_id: 1,
        proto_flags: 0,
        link_type: 1,
    });
    idx.packets.push(crate::model::PacketRecord {
        file_offset: 10,
        ts_rel_us: 1000,
        caplen: 10,
        origlen: 10,
        stream_id: 2,
        proto_flags: 0,
        link_type: 1,
    });
    let mk_stream = |id: u32, src: &str, dst: &str| crate::model::StreamSummary {
        id,
        proto_stream_ord: id,
        proto: crate::model::TransportProto::Tcp,
        src_ip: src.parse().unwrap(),
        src_port: 1234,
        dst_ip: dst.parse().unwrap(),
        dst_port: 80,
        packet_count: 1,
        bytes_a2b: 10,
        bytes_b2a: 0,
        first_pkt: id.saturating_sub(1),
        last_pkt: id.saturating_sub(1),
        truncated: false,
        app_proto: Some("HTTP".to_string()),
    };
    idx.streams.push(mk_stream(0, "10.0.0.99", "10.0.0.98"));
    idx.streams.push(mk_stream(1, "10.0.0.1", "10.0.0.2"));
    idx.streams.push(mk_stream(2, "10.0.0.3", "10.0.0.4"));

    let web_findings = vec![
        WebFinding {
            stream_id: 1,
            frame_number: Some(1),
            method: "GET".to_string(),
            path: "/keep".to_string(),
            status: Some(200),
            location: "query".to_string(),
            category: WebVulnCategory::Sqli,
            severity: Severity::High,
            rule: "rule-keep".to_string(),
            raw_excerpt: "keep".to_string(),
            decoded_excerpt: "keep".to_string(),
            decode_chain: Vec::new(),
        },
        WebFinding {
            stream_id: 2,
            frame_number: Some(2),
            method: "GET".to_string(),
            path: "/drop".to_string(),
            status: Some(200),
            location: "query".to_string(),
            category: WebVulnCategory::Xss,
            severity: Severity::Medium,
            rule: "rule-drop".to_string(),
            raw_excerpt: "drop".to_string(),
            decoded_excerpt: "drop".to_string(),
            decode_chain: Vec::new(),
        },
    ];
    let artifacts = vec![
        ExtractedArtifact {
            id: 1,
            parent_id: None,
            stream_id: 1,
            source: ArtifactSource::HttpResponse,
            filename: "keep.bin".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: 4,
            sha256: "11".repeat(32),
            md5: "22".repeat(16),
            entropy: 1.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: false,
            data: Vec::new(),
        },
        ExtractedArtifact {
            id: 2,
            parent_id: None,
            stream_id: 2,
            source: ArtifactSource::HttpResponse,
            filename: "drop.bin".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: 4,
            sha256: "33".repeat(32),
            md5: "44".repeat(16),
            entropy: 1.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: false,
            data: Vec::new(),
        },
    ];
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "s".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: vec![
            StorylineEvent {
                id: 1,
                stage: StorylineStage::InitialAccess,
                severity: Severity::High,
                title: "EVENT_KEEP".to_string(),
                detail: "keep".to_string(),
                src_ip: Some("10.0.0.1".to_string()),
                dst_ip: Some("10.0.0.2".to_string()),
                stream_id: Some(1),
                frame_number: Some(1),
                ts_rel_ms: Some(0),
                source_module: "web_audit".to_string(),
                attack_mappings: Vec::new(),
            },
            StorylineEvent {
                id: 2,
                stage: StorylineStage::Execution,
                severity: Severity::High,
                title: "EVENT_DROP".to_string(),
                detail: "drop".to_string(),
                src_ip: Some("10.0.0.3".to_string()),
                dst_ip: Some("10.0.0.4".to_string()),
                stream_id: Some(2),
                frame_number: Some(2),
                ts_rel_ms: Some(1),
                source_module: "web_audit".to_string(),
                attack_mappings: Vec::new(),
            },
        ],
        total_events: 2,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let mut matched_frames = HashSet::new();
    matched_frames.insert(1u32);
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: Some("ip.addr == 10.0.0.1"),
        matched_packets: Some(1),
        matched_frames: Some(&matched_frames),
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &web_findings,
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &artifacts,
        tls_summary: &TlsSummary::default(),
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[],
    };
    let out_dir = out_dir_root.0.join("bundle");
    export_evidence_bundle(&input, &out_dir, &EvidenceBundleOptions::default()).unwrap();
    let json_txt = std::fs::read_to_string(out_dir.join("report.json")).unwrap();
    assert!(json_txt.contains("derived_matched_frames_and_streams"));
    assert!(json_txt.contains("EVENT_KEEP"));
    assert!(!json_txt.contains("EVENT_DROP"));
    assert!(json_txt.contains("/keep"));
    assert!(!json_txt.contains("/drop"));
    assert!(json_txt.contains("keep.bin"));
    assert!(!json_txt.contains("drop.bin"));
}

#[test]
fn kv_user_spaced_avoids_overgreedy_swallowing() {
    let mut r = Redactor::new();
    let req = r.redact_text("GET /login?user=alice HTTP/1.1");
    assert_eq!(req, "GET /login?user=USER-001 HTTP/1.1");

    let mut r2 = Redactor::new();
    let pair = r2.redact_text("user=alice password=secret123");
    assert!(!pair.contains("alice"), "leaked alice: {pair}");
    assert!(!pair.contains("secret123"), "leaked secret: {pair}");
    assert!(pair.contains("user=USER-001"), "missing USER-001: {pair}");
    assert!(
        pair.contains("password=[REDACTED-SECRET-001]"),
        "password collapsed: {pair}"
    );

    let mut r3 = Redactor::new();
    let zh = r3.redact_text("user=admin 目标 10.0.0.1");
    assert_eq!(zh, "user=USER-001 目标 IPv4-001");

    let mut r4 = Redactor::new();
    let q = r4.redact_text(r#"username="John Doe" user=Jane Doe, role=ops"#);
    assert!(!q.contains("John Doe"), "leaked quoted user: {q}");
    assert!(!q.contains("Jane Doe"), "leaked unquoted user: {q}");
    assert!(q.contains(", role=ops"), "trailing role mangled: {q}");
    assert!(q.contains("USER-001"), "missing USER-001: {q}");
    assert!(q.contains("USER-002"), "missing USER-002: {q}");

    // R2-03: do not double-redact already-indexed placeholder prefixes followed by text
    let mut r5 = Redactor::new();
    assert_eq!(r5.redact_text("user=USER-001 ok"), "user=USER-001 ok");
    assert_eq!(r5.redaction_count(), 0);

    // R2-03: left-to-right connector trimming preserves trailing phrase starting at connector
    let mut r6 = Redactor::new();
    assert_eq!(
        r6.redact_text("user=alice via proxy"),
        "user=USER-001 via proxy"
    );
}

#[test]
fn build_snapshot_redacts_m4_users_in_summary_and_non_auth_attack_evidence() {
    use crate::auth_lateral::{AuthGroup, AuthLateralReport};

    let cap_dir = TestDir::new("snap_m4_user_cap");
    let cap_path = cap_dir.0.join("case.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let auth = AuthLateralReport {
        groups: vec![
            AuthGroup {
                src_ip: "10.0.0.1".to_string(),
                dst_ip: "10.0.0.2".to_string(),
                dst_port: 21,
                protocol: "FTP".to_string(),
                username: "alice".to_string(),
                attempts: 3,
                successes: 1,
                failures: 2,
                is_bruteforce: false,
                compromised_suspected: true,
                first_frame: 1,
                last_frame: 3,
            },
            AuthGroup {
                src_ip: "10.0.0.1".to_string(),
                dst_ip: "10.0.0.3".to_string(),
                dst_port: 22,
                protocol: "SSH".to_string(),
                username: "Bob Builder".to_string(),
                attempts: 2,
                successes: 1,
                failures: 1,
                is_bruteforce: false,
                compromised_suspected: false,
                first_frame: 4,
                last_frame: 5,
            },
        ],
        ..Default::default()
    };
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "异常登录账号：alice 以及 Bob Builder 关联活动".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: vec![StorylineEvent {
            id: 1,
            stage: StorylineStage::Execution,
            severity: Severity::High,
            title: "WebShell 执行".to_string(),
            detail: "触发关联告警".to_string(),
            src_ip: Some("10.0.0.1".to_string()),
            dst_ip: Some("10.0.0.2".to_string()),
            stream_id: Some(0),
            frame_number: Some(1),
            ts_rel_ms: Some(0),
            source_module: "webshell".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "横向移动".to_string(),
                tactic_id: "TA0008".to_string(),
                technique_id: "T1021".to_string(),
                technique_name: "远程服务".to_string(),
                confidence: "高".to_string(),
                evidence: "用户：alice 与 Bob Builder 共用跳板".to_string(),
            }],
        }],
        total_events: 1,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: Some(&auth),
        lan_anomaly: None,
        diagnostics: &[],
    };
    let opts = EvidenceBundleOptions {
        redact: true,
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        ..EvidenceBundleOptions::default()
    };
    let (snap, _) = build_snapshot(&input, &opts).expect("build redacted snapshot");
    assert!(
        !snap.summary.contains("alice") && !snap.summary.contains("Bob Builder"),
        "leaked M4 username in summary: {}",
        snap.summary
    );
    assert!(
        snap.summary.contains("USER-001") && snap.summary.contains("USER-002"),
        "missing placeholders in summary: {}",
        snap.summary
    );
    let ev_txt = &snap.storyline[0].attack_mappings[0].evidence;
    assert!(
        !ev_txt.contains("alice") && !ev_txt.contains("Bob Builder"),
        "leaked M4 username in non-auth_lateral attack_mappings.evidence: {ev_txt}"
    );
    assert!(
        ev_txt.contains("USER-001") && ev_txt.contains("USER-002"),
        "missing placeholders in non-auth_lateral attack_mappings.evidence: {ev_txt}"
    );
}

#[cfg(windows)]
#[test]
fn load_redaction_config_verifies_windows_file_identity_and_ancestors() {
    let dir = TestDir::new("win_cfg_id");
    let cfg_a = dir.0.join("a.json");
    let cfg_b = dir.0.join("b.json");
    std::fs::write(&cfg_a, r#"{"preserve_ips":["10.0.0.1"]}"#).unwrap();
    std::fs::write(&cfg_b, r#"{"preserve_ips":["10.0.0.2"]}"#).unwrap();

    let file_a = File::open(&cfg_a).expect("open a");
    let id_open_a = crate::fs_safe::file_identity_from_file(&file_a).expect("open id a");
    assert_eq!(
        id_open_a,
        crate::fs_safe::file_identity_from_file(&file_a).expect("stable id a")
    );

    let file_b = File::open(&cfg_b).expect("open b");
    let id_open_b = crate::fs_safe::file_identity_from_file(&file_b).expect("open id b");
    assert_ne!(id_open_a, id_open_b);

    let cfg = load_redaction_config_file(&cfg_a).expect("load valid config");
    assert_eq!(cfg.preserve_ips, vec!["10.0.0.1"]);

    // Junction ancestor must be rejected before opening.
    let junc = dir.0.join("junc");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junc.to_str().unwrap(),
            dir.0.to_str().unwrap(),
        ])
        .status()
        .expect("spawn mklink /J");
    assert!(status.success(), "mklink /J failed: {status}");
    let via_junc = junc.join("a.json");
    let res = load_redaction_config_file(&via_junc);
    let _ = std::fs::remove_dir(&junc);
    assert!(res.is_err(), "junction ancestor must be rejected");
}

#[test]
fn redact_storyline_report_scrubs_all_nested_fields() {
    use crate::auth_lateral::{AuthGroup, AuthLateralReport};
    use crate::intel::{AlertBreakdown, BeaconBucket, BeaconCandidate, EndpointRisk, ScanFinding};
    use crate::lan_anomaly::{Dhcpv6ServerEntry, LanAnomalyReport};

    let cap_path = PathBuf::from("/tmp/secret_case/traffic_alice.pcap");
    let mut report = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: CaptureStats::default(),
        summary: "涉及 198.51.100.10 与用户：alice".to_string(),
        top_endpoints: vec![EndpointRisk {
            ip: "198.51.100.10".to_string(),
            risk_score: 90,
            risk_level: Severity::High,
            bytes_sent: 100,
            bytes_recv: 200,
            upload_download_ratio: 0.5,
            stream_count: 1,
            unique_peers: 1,
            unique_dst_ports: 1,
            http_total: 1,
            http_4xx: 0,
            http_5xx: 0,
            err_rate: 0.0,
            long_conn_count: 0,
            alerts: AlertBreakdown::default(),
            reasons: vec!["外联 c2.evil.test (198.51.100.20)".to_string()],
            sample_stream_id: Some(0),
            first_frame: Some(1),
        }],
        beacons: vec![BeaconCandidate {
            src_ip: "198.51.100.10".to_string(),
            dst_ip: "198.51.100.20".to_string(),
            dst_port: 443,
            proto: "TCP".to_string(),
            sample_count: 10,
            span_ms: 10_000,
            median_interval_ms: 1000.0,
            mean_interval_ms: 1000.0,
            madm_ms: 10.0,
            jitter_ratio: 0.01,
            size_cv: 0.0,
            bucket: BeaconBucket::Fast,
            score: 0.9,
            severity: Severity::High,
            source: "stream".to_string(),
            sample_stream_id: 0,
            first_frame: 1,
            note: Some("beacon to c2.evil.test".to_string()),
            pulses: Vec::new(),
        }],
        scans: vec![
            ScanFinding {
                src_ip: "198.51.100.10".to_string(),
                kind: "垂直端口扫描".to_string(),
                target: "198.51.100.30".to_string(),
                distinct_count: 30,
                sample_stream_id: 0,
                first_frame: 1,
                severity: Severity::High,
            },
            ScanFinding {
                src_ip: "198.51.100.10".to_string(),
                kind: "水平主机扫描".to_string(),
                target: "*:445".to_string(),
                distinct_count: 10,
                sample_stream_id: 0,
                first_frame: 2,
                severity: Severity::High,
            },
        ],
        events: vec![StorylineEvent {
            id: 1,
            stage: StorylineStage::InitialAccess,
            severity: Severity::High,
            title: "FTP 暴力破解 (alice)".to_string(),
            detail: "目标 198.51.100.20 用户：alice MAC=aa:bb:cc:dd:ee:66".to_string(),
            src_ip: Some("198.51.100.10".to_string()),
            dst_ip: Some("198.51.100.20".to_string()),
            stream_id: Some(0),
            frame_number: Some(1),
            ts_rel_ms: Some(0),
            source_module: "auth_lateral".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "凭证访问".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1110".to_string(),
                technique_name: "暴力破解".to_string(),
                confidence: "高".to_string(),
                evidence: "FTP (alice) -> 198.51.100.20 用户：alice".to_string(),
            }],
        }],
        total_events: 1,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let auth = AuthLateralReport {
        groups: vec![AuthGroup {
            src_ip: "198.51.100.10".to_string(),
            dst_ip: "198.51.100.20".to_string(),
            dst_port: 21,
            protocol: "FTP".to_string(),
            username: "alice".to_string(),
            attempts: 5,
            successes: 1,
            failures: 4,
            is_bruteforce: true,
            compromised_suspected: true,
            first_frame: 1,
            last_frame: 5,
        }],
        ..Default::default()
    };
    let lan = LanAnomalyReport {
        dhcpv6_servers: vec![Dhcpv6ServerEntry {
            server_ip: "fe80::1".to_string(),
            server_mac: "aa:bb:cc:dd:ee:66".to_string(),
            server_duid_hex: Some("00030001aabbccddee66".to_string()),
            advertise_count: 1,
            reply_count: 0,
            first_frame: 1,
            last_frame: 1,
        }],
        ..Default::default()
    };
    let mut r = Redactor::new();
    redact_storyline_report(&mut report, &cap_path, Some(&auth), Some(&lan), &mut r);

    let json = serde_json::to_string(&report).unwrap();
    for leaked in [
        "traffic_alice.pcap",
        "198.51.100.10",
        "198.51.100.20",
        "198.51.100.30",
        "c2.evil.test",
        "alice",
        "aa:bb:cc:dd:ee:66",
    ] {
        assert!(!json.contains(leaked), "leaked `{leaked}` in {json}");
    }
    assert!(json.contains("USER-001"), "missing USER-001: {json}");
    assert!(json.contains("MAC-001"), "missing MAC-001: {json}");
    assert!(
        json.contains("*:445"),
        "wildcard horizontal scan target mangled: {json}"
    );
    assert!(json.contains("TA0006") && json.contains("T1110"));
}

#[test]
fn redact_storyline_report_scrubs_attack_mapping_fields() {
    let cap_path = PathBuf::from("/tmp/secret_case/case.pcap");
    let mut report = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: CaptureStats::default(),
        summary: "ok".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: vec![StorylineEvent {
            id: 1,
            stage: StorylineStage::Execution,
            severity: Severity::High,
            title: "title".to_string(),
            detail: "detail".to_string(),
            src_ip: None,
            dst_ip: None,
            stream_id: None,
            frame_number: None,
            ts_rel_ms: None,
            source_module: "ics".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "Persistence via 198.51.100.77".to_string(),
                tactic_id: "TA0110-198.51.100.79".to_string(),
                technique_id: "T0859-198.51.100.78".to_string(),
                technique_name: "Valid Accounts at c2.evil.test / alice@example.org".to_string(),
                confidence: "高-bob@example.net".to_string(),
                evidence: "evidence".to_string(),
            }],
        }],
        total_events: 1,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let mut r = Redactor::new();
    let mut bundle_storyline = report.clone();
    redact_storyline_report(&mut report, &cap_path, None, None, &mut r);

    let json = serde_json::to_string(&report).unwrap();
    for leaked in [
        "198.51.100.77",
        "198.51.100.78",
        "198.51.100.79",
        "c2.evil.test",
        "alice@example.org",
        "bob@example.net",
    ] {
        assert!(!json.contains(leaked), "leaked `{leaked}` in {json}");
    }
    assert!(
        json.contains("IPv4-") && json.contains("HOST-") && json.contains("EMAIL-"),
        "missing placeholders in attack_mappings: {json}"
    );

    // Also verify the `export_evidence_bundle` snapshot path scrubs all attack_mappings fields.
    let cap_dir = TestDir::new("am_cap");
    let out_root = TestDir::new("am_out");
    let out_dir = out_root.0.join("bundle");
    let real_cap = cap_dir.0.join("am.pcap");
    std::fs::write(&real_cap, b"dummy").unwrap();
    let idx = dummy_index(real_cap.clone());
    bundle_storyline.file = real_cap.display().to_string();
    let intel = IntelReport::default();
    let tls_summary = TlsSummary::default();
    let opts = EvidenceBundleOptions {
        redact: true,
        ..EvidenceBundleOptions::default()
    };
    let input = EvidenceInput {
        capture_path: &real_cap,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &bundle_storyline,
        intel: &intel,
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &tls_summary,
        auth_lateral: None,
        lan_anomaly: None,
        diagnostics: &[],
    };
    let bundle = export_evidence_bundle(&input, &out_dir, &opts).expect("export bundle");
    for fname in ["report.json", "storyline.csv", "report.md", "report.html"] {
        let content = std::fs::read_to_string(bundle.out_dir.join(fname)).unwrap();
        for leaked in [
            "198.51.100.77",
            "198.51.100.78",
            "198.51.100.79",
            "c2.evil.test",
            "alice@example.org",
            "bob@example.net",
        ] {
            assert!(
                !content.contains(leaked),
                "leaked `{leaked}` in {fname}: {content}"
            );
        }
    }
}

#[test]
fn evidence_bundle_includes_and_redacts_dhcpv6_and_icmpv6_redirect() {
    use crate::lan_anomaly::{Dhcpv6ServerEntry, Icmpv6RedirectEntry, LanAnomalyReport};

    let cap_dir = TestDir::new("v6lan_cap");
    let out_root = TestDir::new("v6lan_out");
    let cap_path = cap_dir.0.join("v6lan.pcap");
    std::fs::write(&cap_path, b"dummy").unwrap();
    let idx = dummy_index(cap_path.clone());
    let storyline = StorylineReport {
        file: cap_path.display().to_string(),
        format: "Pcap".to_string(),
        stats: idx.stats.clone(),
        summary: "ok".to_string(),
        top_endpoints: Vec::new(),
        beacons: Vec::new(),
        scans: Vec::new(),
        events: Vec::new(),
        total_events: 0,
        truncated: false,
        total_clues: 0,
        clues_truncated: false,
        top_lists_truncated: false,
        packet_fallback_skipped: false,
        beacon_samples_truncated: false,
        beacon_keys_truncated: false,
        sni_truncated: false,
        beacons_truncated: false,
        endpoint_accumulator_truncated: false,
        stream_tracker_truncated: false,
        scan_accumulator_truncated: false,
        tracker_items_truncated: false,
    };
    let lan = LanAnomalyReport {
        rogue_dhcpv6_suspected: true,
        dhcpv6_servers: vec![
            Dhcpv6ServerEntry {
                server_ip: "fe80::1".to_string(),
                server_mac: "aa:bb:cc:dd:ee:11".to_string(),
                server_duid_hex: Some("00030001aabbccddee11".to_string()),
                advertise_count: 2,
                reply_count: 1,
                first_frame: 1,
                last_frame: 3,
            },
            Dhcpv6ServerEntry {
                server_ip: "fe80::2".to_string(),
                server_mac: "aa:bb:cc:dd:ee:22".to_string(),
                server_duid_hex: Some("00030001aabbccddee22".to_string()),
                advertise_count: 3,
                reply_count: 2,
                first_frame: 2,
                last_frame: 4,
            },
        ],
        icmpv6_redirects: vec![Icmpv6RedirectEntry {
            src_ip: "fe80::9".to_string(),
            dst_ip: "fe80::10".to_string(),
            target_ip: "fe80::66".to_string(),
            redirect_dst_ip: "2001:db8::99".to_string(),
            count: 4,
            first_frame: 5,
            last_frame: 8,
        }],
        ..Default::default()
    };
    let input = EvidenceInput {
        capture_path: &cap_path,
        index: &idx,
        filter_expr: None,
        matched_packets: None,
        matched_frames: None,
        storyline: &storyline,
        intel: &IntelReport::default(),
        web_findings: &[],
        webshell_findings: &[],
        tunnel_findings: &[],
        artifacts: &[],
        tls_summary: &TlsSummary::default(),
        auth_lateral: None,
        lan_anomaly: Some(&lan),
        diagnostics: &[],
    };

    // Unredacted bundle
    let raw_dir = out_root.0.join("raw");
    export_evidence_bundle(&input, &raw_dir, &EvidenceBundleOptions::default()).unwrap();
    let raw_json = std::fs::read_to_string(raw_dir.join("report.json")).unwrap();
    let raw_md = std::fs::read_to_string(raw_dir.join("report.md")).unwrap();
    let raw_html = std::fs::read_to_string(raw_dir.join("report.html")).unwrap();
    for (name, content) in [("json", &raw_json), ("md", &raw_md), ("html", &raw_html)] {
        for expected in [
            "fe80::1",
            "fe80::2",
            "aa:bb:cc:dd:ee:11",
            "fe80::66",
            "2001:db8::99",
        ] {
            assert!(
                content.contains(expected),
                "unredacted {name} missing {expected}"
            );
        }
    }
    assert!(raw_json.contains("\"rogue_dhcpv6_suspected\": true"));
    assert!(raw_md.contains("伪造 DHCPv6 预警"));
    assert!(raw_html.contains("<th>DHCPv6 服务器 IP</th>"));
    assert!(raw_html.contains("<th>重定向目的</th>"));

    // Redacted bundle
    let red_dir = out_root.0.join("redacted");
    let opts = EvidenceBundleOptions {
        redact: true,
        generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        ..EvidenceBundleOptions::default()
    };
    export_evidence_bundle(&input, &red_dir, &opts).unwrap();
    for name in ["report.json", "report.md", "report.html"] {
        let txt = std::fs::read_to_string(red_dir.join(name)).unwrap();
        let lower = txt.to_ascii_lowercase();
        for leaked in [
            "fe80::1",
            "fe80::2",
            "fe80::9",
            "fe80::10",
            "fe80::66",
            "2001:db8::99",
            "aa:bb:cc:dd:ee:11",
            "aa:bb:cc:dd:ee:22",
            "00030001aabbccddee11",
        ] {
            assert!(!lower.contains(leaked), "redacted {name} leaked {leaked}");
        }
        assert!(
            txt.contains("MAC-001") && txt.contains("MAC-002"),
            "redacted {name} missing MAC placeholders"
        );
        assert!(
            txt.contains("IPv6-001"),
            "redacted {name} missing IPv6 placeholder"
        );
    }
}
