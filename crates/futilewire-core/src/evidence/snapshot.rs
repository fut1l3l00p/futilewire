use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::intel::AttackMapping;
use crate::model::{CaptureStats, NO_STREAM};

use super::redaction::{
    Redactor, opt_redact, opt_redact_host, opt_redact_mac, opt_redact_opt_host, opt_redact_secret,
    opt_redact_user, opt_redact_with_auth_users,
};
use super::{EvidenceBundleOptions, EvidenceInput};

fn utc_iso8601_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil_from_days algorithm (pure std, zero external deps).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleAttackMapping {
    pub(super) tactic: String,
    pub(super) tactic_id: String,
    pub(super) technique_id: String,
    pub(super) technique_name: String,
    pub(super) confidence: String,
    pub(super) evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleEndpoint {
    pub(super) ip: String,
    pub(super) risk_score: u32,
    pub(super) risk_level: String,
    pub(super) bytes_sent: u64,
    pub(super) bytes_recv: u64,
    pub(super) alerts_total: usize,
    pub(super) reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleBeacon {
    pub(super) src_ip: String,
    pub(super) dst_ip: String,
    pub(super) dst_port: u16,
    pub(super) proto: String,
    pub(super) sample_count: usize,
    pub(super) median_interval_ms: f64,
    pub(super) jitter_ratio: f64,
    pub(super) score: f32,
    pub(super) severity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleStorylineEvent {
    pub(super) id: usize,
    pub(super) stage: String,
    pub(super) severity: String,
    pub(super) title: String,
    pub(super) detail: String,
    pub(super) src_ip: Option<String>,
    pub(super) dst_ip: Option<String>,
    pub(super) stream_id: Option<u32>,
    pub(super) frame_number: Option<u32>,
    pub(super) ts_rel_ms: Option<i64>,
    pub(super) source_module: String,
    pub(super) attack_mappings: Vec<BundleAttackMapping>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleAlertRow {
    pub(super) source: String,
    pub(super) stream_id: u32,
    pub(super) frame_number: Option<u32>,
    pub(super) severity: String,
    pub(super) category: String,
    pub(super) title: String,
    pub(super) location: String,
    pub(super) detail: String,
    pub(super) attack_tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleArtifactMeta {
    pub(super) id: usize,
    pub(super) stream_id: u32,
    pub(super) source: String,
    pub(super) filename: String,
    pub(super) detected_mime: String,
    pub(super) detected_ext: String,
    pub(super) size: usize,
    pub(super) sha256: String,
    pub(super) md5: String,
    pub(super) entropy: f32,
    pub(super) risks: Vec<String>,
    pub(super) truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleTlsCount {
    pub(super) value: String,
    pub(super) count: u64,
    pub(super) first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleTlsSummary {
    pub(super) tls_packets: u64,
    pub(super) client_hello_count: u64,
    pub(super) server_hello_count: u64,
    pub(super) pcapng_dsb_count: u64,
    pub(super) tls_dsb_count: u64,
    pub(super) ja3_top: Vec<BundleTlsCount>,
    pub(super) ja3s_top: Vec<BundleTlsCount>,
    pub(super) sni_top: Vec<BundleTlsCount>,
    pub(super) alpn_top: Vec<BundleTlsCount>,
    pub(super) version_top: Vec<BundleTlsCount>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleAuthGroup {
    pub(super) src_ip: String,
    pub(super) dst_ip: String,
    pub(super) dst_port: u16,
    pub(super) protocol: String,
    pub(super) username: String,
    pub(super) attempts: u64,
    pub(super) successes: u64,
    pub(super) failures: u64,
    pub(super) is_bruteforce: bool,
    pub(super) compromised_suspected: bool,
    pub(super) first_frame: u32,
    pub(super) last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleLateralHint {
    pub(super) src_ip: String,
    pub(super) distinct_target_count: usize,
    pub(super) targets: Vec<String>,
    pub(super) ports: Vec<u16>,
    pub(super) first_frame: u32,
    pub(super) last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleAuthLateral {
    pub(super) total_events: usize,
    pub(super) groups: Vec<BundleAuthGroup>,
    pub(super) lateral_hints: Vec<BundleLateralHint>,
    pub(super) truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleArpAnomaly {
    pub(super) ip: String,
    pub(super) macs: Vec<String>,
    pub(super) mac_changes: u64,
    pub(super) gratuitous_count: u64,
    pub(super) is_gateway_hint: bool,
    pub(super) first_frame: u32,
    pub(super) last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleDhcpServer {
    pub(super) server_ip: String,
    pub(super) server_mac: String,
    pub(super) offer_count: u64,
    pub(super) ack_count: u64,
    pub(super) router_ips: Vec<String>,
    pub(super) dns_ips: Vec<String>,
    pub(super) first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleIcmpRedirect {
    pub(super) src_ip: String,
    pub(super) dst_ip: String,
    pub(super) gateway_ip: String,
    pub(super) code: u8,
    pub(super) inner_dst_ip: Option<String>,
    pub(super) count: u64,
    pub(super) first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleDhcpv6Server {
    pub(super) server_ip: String,
    pub(super) server_mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) server_duid_hex: Option<String>,
    pub(super) advertise_count: u64,
    pub(super) reply_count: u64,
    pub(super) first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleIcmpv6Redirect {
    pub(super) src_ip: String,
    pub(super) dst_ip: String,
    pub(super) target_ip: String,
    pub(super) redirect_dst_ip: String,
    pub(super) count: u64,
    pub(super) first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleLanAnomaly {
    pub(super) arp_spoof_count: usize,
    pub(super) arp_anomalies: Vec<BundleArpAnomaly>,
    pub(super) rogue_dhcp_suspected: bool,
    pub(super) dhcp_servers: Vec<BundleDhcpServer>,
    #[serde(default)]
    pub(super) rogue_dhcpv6_suspected: bool,
    #[serde(default)]
    pub(super) dhcpv6_servers: Vec<BundleDhcpv6Server>,
    pub(super) icmp_redirects: Vec<BundleIcmpRedirect>,
    #[serde(default)]
    pub(super) icmpv6_redirects: Vec<BundleIcmpv6Redirect>,
    pub(super) truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BundleReportJson {
    pub(super) bundle_version: String,
    pub(super) tool_version: String,
    pub(super) generated_at: String,
    pub(super) redacted: bool,
    pub(super) capture_file: String,
    pub(super) capture_format: String,
    pub(super) filter_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) filter_scope: Option<String>,
    pub(super) matched_packets: Option<usize>,
    pub(super) stats: CaptureStats,
    pub(super) summary: String,
    pub(super) top_endpoints: Vec<BundleEndpoint>,
    pub(super) beacons: Vec<BundleBeacon>,
    pub(super) storyline: Vec<BundleStorylineEvent>,
    pub(super) alerts: Vec<BundleAlertRow>,
    pub(super) tls_summary: BundleTlsSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) auth_lateral: Option<BundleAuthLateral>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lan_anomaly: Option<BundleLanAnomaly>,
    pub(super) artifacts: Vec<BundleArtifactMeta>,
    pub(super) diagnostics: Vec<String>,
}

fn build_attack_mappings(
    src: &[AttackMapping],
    redactor: &mut Option<Redactor>,
    auth_users: Option<&[String]>,
) -> Vec<BundleAttackMapping> {
    src.iter()
        .map(|m| BundleAttackMapping {
            tactic: opt_redact(redactor, &m.tactic),
            tactic_id: opt_redact(redactor, &m.tactic_id),
            technique_id: opt_redact(redactor, &m.technique_id),
            technique_name: opt_redact(redactor, &m.technique_name),
            confidence: opt_redact(redactor, &m.confidence),
            evidence: opt_redact_with_auth_users(redactor, &m.evidence, auth_users),
        })
        .collect()
}

struct EvidenceFilterCtx<'a> {
    frames: &'a HashSet<u32>,
    sorted_frames: Vec<u32>,
    streams: HashSet<u32>,
    ips: HashSet<String>,
    endpoint_pairs: HashSet<(String, String)>,
}

pub(super) fn build_snapshot(
    input: &EvidenceInput<'_>,
    opts: &EvidenceBundleOptions,
) -> Result<(BundleReportJson, usize), CoreError> {
    let mut redactor: Option<Redactor> = if opts.redact {
        Some(match opts.redaction_config.as_ref() {
            Some(cfg) => Redactor::with_config(cfg)?,
            None => Redactor::new(),
        })
    } else {
        None
    };

    // Derive matched stream IDs & endpoint IPs when frame-level filtering is supplied.
    let filter_ctx: Option<EvidenceFilterCtx<'_>> = input.matched_frames.map(|frames| {
        let mut streams = HashSet::new();
        let mut ips = HashSet::new();
        let mut endpoint_pairs = HashSet::new();
        for &f1 in frames {
            let idx = f1.saturating_sub(1) as usize;
            if let Some(rec) = input.index.packets.get(idx) {
                if rec.stream_id != NO_STREAM {
                    streams.insert(rec.stream_id);
                    if let Some(st) = input.index.streams.get(rec.stream_id as usize) {
                        let src = st.src_ip.to_string();
                        let dst = st.dst_ip.to_string();
                        ips.insert(src.clone());
                        ips.insert(dst.clone());
                        endpoint_pairs.insert((src, dst));
                    }
                } else if let Some((src, dst)) = input.index.non_stream_endpoints.get(&(idx as u32))
                {
                    let src = src.to_string();
                    let dst = dst.to_string();
                    ips.insert(src.clone());
                    ips.insert(dst.clone());
                    endpoint_pairs.insert((src, dst));
                }
            }
        }
        let mut sorted_frames: Vec<u32> = frames.iter().copied().collect();
        sorted_frames.sort_unstable();
        EvidenceFilterCtx {
            frames,
            sorted_frames,
            streams,
            ips,
            endpoint_pairs,
        }
    });
    let filter_scope = filter_ctx
        .as_ref()
        .map(|_| "derived_matched_frames_and_streams".to_string());
    let keep_frame_or_stream = |frame: Option<u32>, stream: Option<u32>| -> bool {
        let Some(ctx) = filter_ctx.as_ref() else {
            return true;
        };
        frame.is_some_and(|f| ctx.frames.contains(&f))
            || stream.is_some_and(|s| ctx.streams.contains(&s))
    };
    let keep_ip = |ip: &str| -> bool {
        let Some(ctx) = filter_ctx.as_ref() else {
            return true;
        };
        ctx.ips.contains(ip)
    };
    let keep_range_correlated = |first: u32, last: u32, correlated: bool| -> bool {
        let Some(ctx) = filter_ctx.as_ref() else {
            return true;
        };
        let idx = ctx.sorted_frames.partition_point(|&f| f < first);
        let range_hit = ctx.sorted_frames.get(idx).is_some_and(|&f| f <= last);
        if !range_hit {
            return false;
        }
        correlated || ctx.frames.contains(&first) || ctx.frames.contains(&last)
    };
    let mut auth_users: Vec<String> = Vec::new();
    if opts.redact
        && let Some(al) = input.auth_lateral
    {
        let mut seen = HashSet::new();
        for g in &al.groups {
            if !g.username.is_empty() && seen.insert(g.username.clone()) {
                auth_users.push(g.username.clone());
            }
        }
        for ev in &al.events {
            if !ev.username.is_empty() && seen.insert(ev.username.clone()) {
                auth_users.push(ev.username.clone());
            }
        }
    }

    let capture_file = match redactor.as_mut() {
        Some(r) => {
            // Pre-register all webshell matched keys so `storyline` (`密钥=...`) and
            // `alerts` share the exact same `[REDACTED-SECRET-NNN]` placeholder.
            for ws in input
                .webshell_findings
                .iter()
                .filter(|w| keep_frame_or_stream(w.frame_number, Some(w.stream_id)))
            {
                if let Some(ref k) = ws.matched_key {
                    r.register_secret_exact(k);
                }
            }
            // Pre-register all M4 usernames and MACs before redacting storyline so
            // all 5 bundle files assign identical USER-NNN / MAC-NNN placeholders.
            for u in &auth_users {
                r.register_user_exact(u);
            }
            if let Some(lan) = input.lan_anomaly {
                for a in &lan.arp_anomalies {
                    for m in &a.macs {
                        r.register_mac_exact(m);
                    }
                }
                for d in &lan.dhcp_servers {
                    r.register_mac_exact(&d.server_mac);
                }
                for d6 in &lan.dhcpv6_servers {
                    r.register_mac_exact(&d6.server_mac);
                }
            }
            let capture_file = r.redact_capture_path(input.capture_path);
            if input.index.path != input.capture_path {
                r.redact_capture_path(&input.index.path);
            }
            capture_file
        }
        None => input.capture_path.display().to_string(),
    };
    // Match longer usernames first so `：abx` is replaced before `：ab`.
    auth_users.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let generated_at = opts.generated_at.clone().unwrap_or_else(utc_iso8601_now);
    let filter_expr = input.filter_expr.map(|f| opt_redact(&mut redactor, f));
    let all_auth_users = (!auth_users.is_empty()).then_some(auth_users.as_slice());
    let summary =
        opt_redact_with_auth_users(&mut redactor, &input.storyline.summary, all_auth_users);

    let top_endpoints: Vec<BundleEndpoint> = input
        .intel
        .endpoints
        .iter()
        .filter(|e| keep_ip(&e.ip))
        .take(50)
        .map(|e| BundleEndpoint {
            ip: opt_redact_host(&mut redactor, &e.ip),
            risk_score: e.risk_score,
            risk_level: e.risk_level.label().to_string(),
            bytes_sent: e.bytes_sent,
            bytes_recv: e.bytes_recv,
            alerts_total: e.alerts.total(),
            reasons: e
                .reasons
                .iter()
                .map(|r| opt_redact(&mut redactor, r))
                .collect(),
        })
        .collect();

    let beacons: Vec<BundleBeacon> = input
        .intel
        .beacons
        .iter()
        .filter(|b| {
            keep_frame_or_stream(Some(b.first_frame), Some(b.sample_stream_id))
                || (keep_ip(&b.src_ip) && keep_ip(&b.dst_ip))
        })
        .take(50)
        .map(|b| BundleBeacon {
            src_ip: opt_redact_host(&mut redactor, &b.src_ip),
            dst_ip: opt_redact_host(&mut redactor, &b.dst_ip),
            dst_port: b.dst_port,
            proto: b.proto.clone(),
            sample_count: b.sample_count,
            median_interval_ms: b.median_interval_ms,
            jitter_ratio: b.jitter_ratio,
            score: b.score,
            severity: b.severity.label().to_string(),
        })
        .collect();

    let storyline: Vec<BundleStorylineEvent> = input
        .storyline
        .events
        .iter()
        .filter(|ev| keep_frame_or_stream(ev.frame_number, ev.stream_id))
        .map(|ev| {
            let ev_auth_users = (ev.source_module == "auth_lateral" && !auth_users.is_empty())
                .then_some(auth_users.as_slice());
            BundleStorylineEvent {
                id: ev.id,
                stage: ev.stage.label().to_string(),
                severity: ev.severity.label().to_string(),
                title: opt_redact_with_auth_users(&mut redactor, &ev.title, ev_auth_users),
                detail: opt_redact_with_auth_users(&mut redactor, &ev.detail, ev_auth_users),
                src_ip: opt_redact_opt_host(&mut redactor, &ev.src_ip),
                dst_ip: opt_redact_opt_host(&mut redactor, &ev.dst_ip),
                stream_id: ev.stream_id,
                frame_number: ev.frame_number,
                ts_rel_ms: ev.ts_rel_ms,
                source_module: ev.source_module.clone(),
                attack_mappings: build_attack_mappings(
                    &ev.attack_mappings,
                    &mut redactor,
                    all_auth_users,
                ),
            }
        })
        .collect();

    let mut alerts = Vec::new();
    for wf in input
        .web_findings
        .iter()
        .filter(|w| keep_frame_or_stream(w.frame_number, Some(w.stream_id)))
    {
        let attack_tag = match wf.category {
            crate::web_audit::WebVulnCategory::FileUpload => "TA0003/T1505.003",
            crate::web_audit::WebVulnCategory::InfoLeak => "TA0006/T1552",
            _ => "TA0001/T1190",
        };
        alerts.push(BundleAlertRow {
            source: "web_audit".to_string(),
            stream_id: wf.stream_id,
            frame_number: wf.frame_number,
            severity: wf.severity.label().to_string(),
            category: wf.category.label().to_string(),
            title: opt_redact(&mut redactor, &format!("{} {}", wf.method, wf.path)),
            location: opt_redact(&mut redactor, &wf.location),
            detail: opt_redact(
                &mut redactor,
                &format!("规则={} | 摘录={}", wf.rule, wf.decoded_excerpt),
            ),
            attack_tags: vec![attack_tag.to_string()],
        });
    }
    for ws in input
        .webshell_findings
        .iter()
        .filter(|w| keep_frame_or_stream(w.frame_number, Some(w.stream_id)))
    {
        let mut detail = format!("加密={} | 置信度={}", ws.cipher, ws.confidence.label());
        if let Some(ref k) = ws.matched_key {
            let masked_key = opt_redact_secret(&mut redactor, k);
            detail.push_str(&format!(" | 密钥={masked_key}"));
        }
        if let Some(ref dr) = ws.decrypted_request {
            let preview: String = dr.chars().take(120).collect();
            detail.push_str(&format!(" | 请求={}", opt_redact(&mut redactor, &preview)));
        }
        let host = opt_redact_host(&mut redactor, &ws.host);
        let path = opt_redact(&mut redactor, &ws.path);
        alerts.push(BundleAlertRow {
            source: "webshell".to_string(),
            stream_id: ws.stream_id,
            frame_number: ws.frame_number,
            severity: match ws.confidence {
                crate::webshell::WebshellConfidence::Confirmed => "危急",
                crate::webshell::WebshellConfidence::High => "高",
                crate::webshell::WebshellConfidence::Medium => "中",
            }
            .to_string(),
            category: ws.family.label().to_string(),
            title: format!("{} {host}{path}", opt_redact(&mut redactor, &ws.variant)),
            location: format!("stream {}", ws.stream_id),
            detail,
            attack_tags: vec!["TA0003/T1505.003".to_string()],
        });
    }
    for tn in input
        .tunnel_findings
        .iter()
        .filter(|t| keep_frame_or_stream(t.frame_number, Some(t.stream_id)))
    {
        let tech = match tn.kind {
            crate::webshell::TunnelKind::Suo5
            | crate::webshell::TunnelKind::ReGeorg
            | crate::webshell::TunnelKind::CobaltStrike => "TA0011/T1071.001",
            _ => "TA0011/T1572",
        };
        alerts.push(BundleAlertRow {
            source: "tunnel".to_string(),
            stream_id: tn.stream_id,
            frame_number: tn.frame_number,
            severity: match tn.confidence {
                crate::webshell::WebshellConfidence::Confirmed => "危急",
                crate::webshell::WebshellConfidence::High => "高",
                crate::webshell::WebshellConfidence::Medium => "中",
            }
            .to_string(),
            category: tn.kind.label().to_string(),
            title: opt_redact(&mut redactor, &tn.endpoint),
            location: format!("stream {}", tn.stream_id),
            detail: opt_redact(&mut redactor, &tn.indicators.join("；")),
            attack_tags: vec![tech.to_string()],
        });
    }

    let artifacts: Vec<BundleArtifactMeta> = input
        .artifacts
        .iter()
        .filter(|a| keep_frame_or_stream(None, Some(a.stream_id)))
        .map(|a| BundleArtifactMeta {
            id: a.id,
            stream_id: a.stream_id,
            source: format!("{:?}", a.source),
            filename: opt_redact(&mut redactor, &a.filename),
            detected_mime: a.detected_mime.clone(),
            detected_ext: a.detected_ext.clone(),
            size: a.size,
            sha256: a.sha256.clone(),
            md5: a.md5.clone(),
            entropy: a.entropy,
            risks: a.risks.iter().map(|r| format!("{r:?}")).collect(),
            truncated: a.truncated,
        })
        .collect();

    let tls_summary = BundleTlsSummary {
        tls_packets: input.tls_summary.tls_packets,
        client_hello_count: input.tls_summary.client_hello_count,
        server_hello_count: input.tls_summary.server_hello_count,
        pcapng_dsb_count: input.tls_summary.pcapng_dsb_count,
        tls_dsb_count: input.tls_summary.tls_dsb_count,
        ja3_top: input
            .tls_summary
            .ja3_top
            .iter()
            .filter(|e| keep_frame_or_stream(Some(e.first_frame), None))
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        ja3s_top: input
            .tls_summary
            .ja3s_top
            .iter()
            .filter(|e| keep_frame_or_stream(Some(e.first_frame), None))
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        sni_top: input
            .tls_summary
            .sni_top
            .iter()
            .filter(|e| keep_frame_or_stream(Some(e.first_frame), None))
            .take(30)
            .map(|e| BundleTlsCount {
                value: opt_redact_host(&mut redactor, &e.value),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        alpn_top: input
            .tls_summary
            .alpn_top
            .iter()
            .filter(|e| keep_frame_or_stream(Some(e.first_frame), None))
            .take(30)
            .map(|e| BundleTlsCount {
                value: opt_redact(&mut redactor, &e.value),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        version_top: input
            .tls_summary
            .version_top
            .iter()
            .filter(|e| keep_frame_or_stream(Some(e.first_frame), None))
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
    };

    let auth_lateral = input.auth_lateral.map(|a| {
        let matching_groups: Vec<_> = a
            .groups
            .iter()
            .filter(|g| {
                let correlated = filter_ctx.as_ref().is_some_and(|ctx| {
                    ctx.endpoint_pairs
                        .contains(&(g.src_ip.clone(), g.dst_ip.clone()))
                }) || (keep_ip(&g.src_ip) && keep_ip(&g.dst_ip));
                keep_range_correlated(g.first_frame, g.last_frame, correlated)
            })
            .collect();
        let groups_total = matching_groups.len();
        let filtered_groups: Vec<_> = matching_groups.into_iter().take(100).collect();
        let filtered_events = if filter_ctx.is_some() {
            a.events
                .iter()
                .filter(|ev| keep_frame_or_stream(Some(ev.frame_number), ev.stream_id))
                .count()
        } else {
            a.total_events
        };
        let matching_hints: Vec<_> = a
            .lateral_hints
            .iter()
            .filter(|h| {
                let correlated =
                    keep_ip(&h.src_ip) || h.targets.iter().any(|target| keep_ip(target));
                keep_range_correlated(h.first_frame, h.last_frame, correlated)
            })
            .collect();
        let hints_total = matching_hints.len();
        let hints_targets_truncated = matching_hints.iter().any(|h| h.targets_truncated);
        let lateral_hints = matching_hints
            .into_iter()
            .take(50)
            .map(|h| BundleLateralHint {
                src_ip: opt_redact_host(&mut redactor, &h.src_ip),
                distinct_target_count: h.distinct_target_count,
                targets: h
                    .targets
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                ports: h.ports.clone(),
                first_frame: h.first_frame,
                last_frame: h.last_frame,
            })
            .collect();
        BundleAuthLateral {
            total_events: filtered_events,
            groups: filtered_groups
                .into_iter()
                .map(|g| BundleAuthGroup {
                    src_ip: opt_redact_host(&mut redactor, &g.src_ip),
                    dst_ip: opt_redact_host(&mut redactor, &g.dst_ip),
                    dst_port: g.dst_port,
                    protocol: g.protocol.clone(),
                    username: opt_redact_user(&mut redactor, &g.username),
                    attempts: g.attempts,
                    successes: g.successes,
                    failures: g.failures,
                    is_bruteforce: g.is_bruteforce,
                    compromised_suspected: g.compromised_suspected,
                    first_frame: g.first_frame,
                    last_frame: g.last_frame,
                })
                .collect(),
            lateral_hints,
            truncated: a.events_truncated
                || a.groups_truncated
                || a.lateral_truncated
                || groups_total > 100
                || hints_total > 50
                || hints_targets_truncated,
        }
    });

    let lan_anomaly = input.lan_anomaly.map(|l| {
        let matching_arp: Vec<_> = l
            .arp_anomalies
            .iter()
            .filter(|e| keep_range_correlated(e.first_frame, e.last_frame, keep_ip(&e.ip)))
            .collect();
        let arp_total = matching_arp.len();
        let arp_spoof_count = if filter_ctx.is_some() {
            arp_total
        } else {
            l.arp_spoof_count.max(arp_total)
        };
        let arp_anomalies: Vec<_> = matching_arp
            .into_iter()
            .take(100)
            .map(|e| BundleArpAnomaly {
                ip: opt_redact_host(&mut redactor, &e.ip),
                macs: e
                    .macs
                    .iter()
                    .map(|m| opt_redact_mac(&mut redactor, m))
                    .collect(),
                mac_changes: e.mac_changes,
                gratuitous_count: e.gratuitous_count,
                is_gateway_hint: e.is_gateway_hint,
                first_frame: e.first_frame,
                last_frame: e.last_frame,
            })
            .collect();
        let dhcp_servers: Vec<_> = l
            .dhcp_servers
            .iter()
            .filter(|d| {
                let correlated = keep_ip(&d.server_ip)
                    || d.router_ips.iter().any(|ip| keep_ip(ip))
                    || d.dns_ips.iter().any(|ip| keep_ip(ip));
                keep_range_correlated(d.first_frame, d.last_frame, correlated)
            })
            .map(|d| BundleDhcpServer {
                server_ip: opt_redact_host(&mut redactor, &d.server_ip),
                server_mac: opt_redact_mac(&mut redactor, &d.server_mac),
                offer_count: d.offer_count,
                ack_count: d.ack_count,
                router_ips: d
                    .router_ips
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                dns_ips: d
                    .dns_ips
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                first_frame: d.first_frame,
            })
            .collect();
        let dhcpv6_servers: Vec<_> = l
            .dhcpv6_servers
            .iter()
            .filter(|d| keep_range_correlated(d.first_frame, d.last_frame, keep_ip(&d.server_ip)))
            .map(|d| BundleDhcpv6Server {
                server_ip: opt_redact_host(&mut redactor, &d.server_ip),
                server_mac: opt_redact_mac(&mut redactor, &d.server_mac),
                server_duid_hex: d
                    .server_duid_hex
                    .as_deref()
                    .map(|v| opt_redact_secret(&mut redactor, v)),
                advertise_count: d.advertise_count,
                reply_count: d.reply_count,
                first_frame: d.first_frame,
            })
            .collect();
        let matching_icmp: Vec<_> = l
            .icmp_redirects
            .iter()
            .filter(|r| {
                let correlated = keep_ip(&r.src_ip)
                    || keep_ip(&r.dst_ip)
                    || keep_ip(&r.gateway_ip)
                    || r.inner_dst_ip.as_deref().is_some_and(keep_ip);
                keep_range_correlated(r.first_frame, r.last_frame, correlated)
            })
            .collect();
        let icmp_total = matching_icmp.len();
        let icmp_redirects: Vec<_> = matching_icmp
            .into_iter()
            .take(100)
            .map(|r| BundleIcmpRedirect {
                src_ip: opt_redact_host(&mut redactor, &r.src_ip),
                dst_ip: opt_redact_host(&mut redactor, &r.dst_ip),
                gateway_ip: opt_redact_host(&mut redactor, &r.gateway_ip),
                code: r.code,
                inner_dst_ip: r
                    .inner_dst_ip
                    .as_deref()
                    .map(|ip| opt_redact_host(&mut redactor, ip)),
                count: r.count,
                first_frame: r.first_frame,
            })
            .collect();
        let matching_icmpv6: Vec<_> = l
            .icmpv6_redirects
            .iter()
            .filter(|r| {
                let correlated = keep_ip(&r.src_ip)
                    || keep_ip(&r.dst_ip)
                    || keep_ip(&r.target_ip)
                    || keep_ip(&r.redirect_dst_ip);
                keep_range_correlated(r.first_frame, r.last_frame, correlated)
            })
            .collect();
        let icmpv6_total = matching_icmpv6.len();
        let icmpv6_redirects: Vec<_> = matching_icmpv6
            .into_iter()
            .take(100)
            .map(|r| BundleIcmpv6Redirect {
                src_ip: opt_redact_host(&mut redactor, &r.src_ip),
                dst_ip: opt_redact_host(&mut redactor, &r.dst_ip),
                target_ip: opt_redact_host(&mut redactor, &r.target_ip),
                redirect_dst_ip: opt_redact_host(&mut redactor, &r.redirect_dst_ip),
                count: r.count,
                first_frame: r.first_frame,
            })
            .collect();
        BundleLanAnomaly {
            arp_spoof_count,
            arp_anomalies,
            rogue_dhcp_suspected: dhcp_servers.len() >= 2,
            dhcp_servers,
            rogue_dhcpv6_suspected: dhcpv6_servers.len() >= 2,
            dhcpv6_servers,
            icmp_redirects,
            icmpv6_redirects,
            truncated: l.truncated
                || l.arp_truncated
                || l.dhcp_truncated
                || l.dhcpv6_truncated
                || l.icmp_truncated
                || l.icmpv6_truncated
                || arp_total > 100
                || icmp_total > 100
                || icmpv6_total > 100,
        }
    });

    let mut diagnostics: Vec<String> = input
        .diagnostics
        .iter()
        .map(|d| opt_redact(&mut redactor, d))
        .collect();
    for note in input.storyline.degradation_notes() {
        diagnostics.push(opt_redact(&mut redactor, &note));
    }

    let redaction_count = redactor.as_ref().map_or(0, Redactor::redaction_count);

    let report = BundleReportJson {
        bundle_version: opts.bundle_version.clone(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at,
        redacted: opts.redact,
        capture_file,
        capture_format: format!("{:?}", input.index.format),
        filter_expr,
        filter_scope,
        matched_packets: input.matched_packets,
        stats: input.index.stats.clone(),
        summary,
        top_endpoints,
        beacons,
        storyline,
        alerts,
        tls_summary,
        auth_lateral,
        lan_anomaly,
        artifacts,
        diagnostics,
    };

    Ok((report, redaction_count))
}
