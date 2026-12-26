//! Bounded entity correlation graph (Host <-> Protocol <-> Domain / JA3 / Artifact)
//! with deterministic layout and zero randomness.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::auth_lateral::AuthLateralReport;
use crate::dns_deep::DnsDeepReport;
use crate::extract::{ArtifactRisk, ExtractedArtifact};
use crate::http::HttpTransaction;
use crate::intel::IntelReport;
use crate::mail::MailReport;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, sanitize_terminal_inline};
use crate::tls::TlsSummary;
use crate::web_audit::{Severity, WebFinding};
use crate::webshell::{TunnelFinding, WebshellConfidence, WebshellFinding};

/// Hard maximum nodes emitted in [`CorrelationGraph`].
pub const MAX_GRAPH_NODES: usize = 200;
/// Hard maximum edges emitted in [`CorrelationGraph`].
pub const MAX_GRAPH_EDGES: usize = 500;
/// Hard cap on raw candidate nodes accumulated before Top-K trimming.
pub const MAX_GRAPH_RAW_NODES: usize = 16_384;
/// Hard cap on raw candidate edges accumulated before Top-K trimming.
pub const MAX_GRAPH_RAW_EDGES: usize = 32_768;
/// Hard cap on deterministic spring-layout refinement iterations.
pub const MAX_GRAPH_LAYOUT_ITERS: usize = 50;

/// Entity category in the correlation graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GraphNodeKind {
    Host,
    Domain,
    Ja3,
    Artifact,
}

impl GraphNodeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Host => "主机",
            Self::Domain => "域名",
            Self::Ja3 => "JA3",
            Self::Artifact => "工件",
        }
    }
}

/// One bounded graph node with deterministic normalized coordinates in `[0.06, 0.94]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: u32,
    pub kind: GraphNodeKind,
    pub key: String,
    pub label: String,
    pub risk_level: Severity,
    pub alert_count: u32,
    pub traffic_bytes: u64,
    pub packet_count: u64,
    pub sample_frame_no: Option<u32>,
    pub sample_stream_id: Option<u32>,
    pub filter_expr: String,
    pub x: f32,
    pub y: f32,
}

/// One bounded directed/labeled relation between two graph nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: u32,
    pub to: u32,
    pub relation: String,
    pub weight: u64,
    pub packet_count: u64,
    pub has_alert: bool,
    pub sample_stream_id: Option<u32>,
    pub sample_frame_no: Option<u32>,
}

/// Complete bounded correlation graph with explicit truncation metadata.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CorrelationGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub nodes_truncated: bool,
    pub edges_truncated: bool,
    pub total_nodes_seen: usize,
    pub total_edges_seen: usize,
}

/// Borrowed analysis inputs used to construct a [`CorrelationGraph`].
pub struct GraphBuildInput<'a> {
    pub index: &'a CaptureIndex,
    pub http_txns: &'a [HttpTransaction],
    pub tls_summary: Option<&'a TlsSummary>,
    pub artifacts: &'a [ExtractedArtifact],
    pub web_findings: &'a [WebFinding],
    pub webshell_findings: &'a [WebshellFinding],
    pub tunnel_findings: &'a [TunnelFinding],
    pub intel: Option<&'a IntelReport>,
    pub auth_lateral: Option<&'a AuthLateralReport>,
    pub dns_deep: Option<&'a DnsDeepReport>,
    pub mail: Option<&'a MailReport>,
}

impl<'a> GraphBuildInput<'a> {
    /// Construct a minimal graph input from a [`CaptureIndex`] alone.
    pub fn from_index(index: &'a CaptureIndex) -> Self {
        Self {
            index,
            http_txns: &[],
            tls_summary: None,
            artifacts: &[],
            web_findings: &[],
            webshell_findings: &[],
            tunnel_findings: &[],
            intel: None,
            auth_lateral: None,
            dns_deep: None,
            mail: None,
        }
    }
}

#[derive(Clone)]
struct RawNode {
    kind: GraphNodeKind,
    key: String,
    label: String,
    risk_level: Severity,
    alert_count: u32,
    traffic_bytes: u64,
    packet_count: u64,
    sample_frame_no: Option<u32>,
    sample_stream_id: Option<u32>,
    filter_expr: String,
}

#[derive(Clone)]
struct RawEdge {
    from_key: String,
    to_key: String,
    relation: String,
    weight: u64,
    packet_count: u64,
    has_alert: bool,
    sample_stream_id: Option<u32>,
    sample_frame_no: Option<u32>,
}

struct GraphAccumulator {
    nodes: BTreeMap<String, RawNode>,
    edges: BTreeMap<(String, String, String), RawEdge>,
    total_nodes_seen: usize,
    total_edges_seen: usize,
    raw_nodes_capped: bool,
    raw_edges_capped: bool,
}

impl GraphAccumulator {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            total_nodes_seen: 0,
            total_edges_seen: 0,
            raw_nodes_capped: false,
            raw_edges_capped: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn touch_node(
        &mut self,
        kind: GraphNodeKind,
        canonical_id: &str,
        label: &str,
        bytes: u64,
        packets: u64,
        risk: Severity,
        alert_inc: u32,
        sample_stream_id: Option<u32>,
        sample_frame_no: Option<u32>,
        filter_expr: String,
    ) -> Option<String> {
        let key = format!("{}:{canonical_id}", kind_prefix(kind));
        if let Some(node) = self.nodes.get_mut(&key) {
            node.traffic_bytes = node.traffic_bytes.saturating_add(bytes);
            node.packet_count = node.packet_count.saturating_add(packets);
            node.alert_count = node.alert_count.saturating_add(alert_inc);
            if risk > node.risk_level {
                node.risk_level = risk;
            }
            if node.sample_stream_id.is_none() {
                node.sample_stream_id = sample_stream_id;
            }
            if node.sample_frame_no.is_none() {
                node.sample_frame_no = sample_frame_no;
            }
            return Some(key);
        }
        self.total_nodes_seen = self.total_nodes_seen.saturating_add(1);
        if self.nodes.len() >= MAX_GRAPH_RAW_NODES {
            self.raw_nodes_capped = true;
            return None;
        }
        self.nodes.insert(
            key.clone(),
            RawNode {
                kind,
                key: key.clone(),
                label: truncate_label(&sanitize_terminal_inline(label), 48),
                risk_level: risk,
                alert_count: alert_inc,
                traffic_bytes: bytes,
                packet_count: packets,
                sample_frame_no,
                sample_stream_id,
                filter_expr,
            },
        );
        Some(key)
    }

    #[allow(clippy::too_many_arguments)]
    fn touch_host(
        &mut self,
        raw_ip: &str,
        bytes: u64,
        packets: u64,
        risk: Severity,
        alert_inc: u32,
        sample_stream_id: Option<u32>,
        sample_frame_no: Option<u32>,
    ) -> Option<String> {
        let ip_str = canonical_ip(raw_ip)?;
        let filter = if ip_str.contains(':') {
            format!("ipv6.addr == {ip_str}")
        } else {
            format!("ip.addr == {ip_str}")
        };
        self.touch_node(
            GraphNodeKind::Host,
            &ip_str,
            &ip_str,
            bytes,
            packets,
            risk,
            alert_inc,
            sample_stream_id,
            sample_frame_no,
            filter,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn touch_domain(
        &mut self,
        raw_domain: &str,
        bytes: u64,
        packets: u64,
        risk: Severity,
        alert_inc: u32,
        sample_stream_id: Option<u32>,
        sample_frame_no: Option<u32>,
        source: DomainSource,
    ) -> Option<String> {
        let dom = normalize_domain(raw_domain)?;
        let escaped = escape_filter_value(&dom);
        let filter = match source {
            DomainSource::Dns => format!("dns.qry.name contains \"{escaped}\""),
            DomainSource::Tls => {
                format!("tls.handshake.extensions_server_name contains \"{escaped}\"")
            }
            DomainSource::Http => format!("http.host contains \"{escaped}\""),
        };
        self.touch_node(
            GraphNodeKind::Domain,
            &dom,
            &dom,
            bytes,
            packets,
            risk,
            alert_inc,
            sample_stream_id,
            sample_frame_no,
            filter,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn touch_ja3(
        &mut self,
        raw_hash: &str,
        is_server: bool,
        count: u64,
        risk: Severity,
        alert_inc: u32,
        sample_stream_id: Option<u32>,
        sample_frame_no: Option<u32>,
    ) -> Option<String> {
        let h = raw_hash.trim().to_ascii_lowercase();
        if h.len() < 8 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let field = if is_server { "tls.ja3s" } else { "tls.ja3" };
        let short = if h.len() > 10 { &h[..10] } else { &h };
        let tag = if is_server { "JA3S" } else { "JA3" };
        let label = format!("{tag} {short}");
        let filter = format!("{field} == \"{h}\"");
        let canonical = format!("{}:{h}", if is_server { "s" } else { "c" });
        self.touch_node(
            GraphNodeKind::Ja3,
            &canonical,
            &label,
            0,
            count,
            risk,
            alert_inc,
            sample_stream_id,
            sample_frame_no,
            filter,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn touch_edge(
        &mut self,
        from_key: &str,
        to_key: &str,
        relation: &str,
        weight: u64,
        packets: u64,
        has_alert: bool,
        sample_stream_id: Option<u32>,
        sample_frame_no: Option<u32>,
    ) {
        if from_key == to_key {
            return;
        }
        // Canonicalize undirected endpoint ordering so A->B and B->A of same relation merge.
        let (a, b) = if from_key <= to_key {
            (from_key.to_string(), to_key.to_string())
        } else {
            (to_key.to_string(), from_key.to_string())
        };
        let rel = relation.to_string();
        let edge_key = (a.clone(), b.clone(), rel.clone());
        if let Some(edge) = self.edges.get_mut(&edge_key) {
            edge.weight = edge.weight.saturating_add(weight);
            edge.packet_count = edge.packet_count.saturating_add(packets);
            edge.has_alert |= has_alert;
            if edge.sample_stream_id.is_none() {
                edge.sample_stream_id = sample_stream_id;
            }
            if edge.sample_frame_no.is_none() {
                edge.sample_frame_no = sample_frame_no;
            }
            return;
        }
        self.total_edges_seen = self.total_edges_seen.saturating_add(1);
        if self.edges.len() >= MAX_GRAPH_RAW_EDGES {
            self.raw_edges_capped = true;
            return;
        }
        self.edges.insert(
            edge_key,
            RawEdge {
                from_key: a,
                to_key: b,
                relation: rel,
                weight,
                packet_count: packets,
                has_alert,
                sample_stream_id,
                sample_frame_no,
            },
        );
    }

    fn flag_stream_alert(&mut self, index: &CaptureIndex, stream_id: u32, risk: Severity) {
        let Some(s) = find_stream(index, stream_id) else {
            return;
        };
        let frame_no = Some(s.first_pkt.saturating_add(1));
        let src_k = self.touch_host(
            &s.src_ip.to_string(),
            0,
            0,
            risk,
            1,
            Some(stream_id),
            frame_no,
        );
        let dst_k = self.touch_host(
            &s.dst_ip.to_string(),
            0,
            0,
            risk,
            1,
            Some(stream_id),
            frame_no,
        );
        if let (Some(a), Some(b)) = (src_k, dst_k) {
            let rel = s.app_proto.as_deref().unwrap_or(match s.proto {
                TransportProto::Tcp => "TCP",
                TransportProto::Udp => "UDP",
                TransportProto::Icmp => "ICMP",
                TransportProto::Other(_) => "Alert",
            });
            self.touch_edge(&a, &b, rel, 1, 0, true, Some(stream_id), frame_no);
        }
    }
}

#[derive(Clone, Copy)]
enum DomainSource {
    Dns,
    Tls,
    Http,
}

fn kind_prefix(k: GraphNodeKind) -> &'static str {
    match k {
        GraphNodeKind::Host => "host",
        GraphNodeKind::Domain => "dom",
        GraphNodeKind::Ja3 => "ja3",
        GraphNodeKind::Artifact => "art",
    }
}

fn canonical_ip(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some((host, _)) = trimmed.rsplit_once(':')
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Some(ip.to_string());
    }
    None
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(inner, _)| inner).unwrap_or(rest)
    } else if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.parse::<u16>().is_ok()
    {
        host
    } else {
        trimmed
    };
    let s = sanitize_terminal_inline(without_port)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || s.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(s)
}

fn escape_filter_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

fn confidence_to_severity(c: WebshellConfidence) -> Severity {
    match c {
        WebshellConfidence::Confirmed => Severity::Critical,
        WebshellConfidence::High => Severity::High,
        WebshellConfidence::Medium => Severity::Medium,
    }
}

fn find_stream(index: &CaptureIndex, stream_id: u32) -> Option<&crate::model::StreamSummary> {
    index
        .streams
        .get(stream_id as usize)
        .filter(|s| s.id == stream_id)
        .or_else(|| index.streams.iter().find(|s| s.id == stream_id))
}

fn stream_endpoints(index: &CaptureIndex, stream_id: u32) -> Option<(String, String, u32)> {
    let s = find_stream(index, stream_id)?;
    Some((
        s.src_ip.to_string(),
        s.dst_ip.to_string(),
        s.first_pkt.saturating_add(1),
    ))
}

/// Build a strictly bounded [`CorrelationGraph`] with deterministic layout.
pub fn build_correlation_graph(input: &GraphBuildInput<'_>) -> CorrelationGraph {
    let index = input.index;
    let mut acc = GraphAccumulator::new();

    // 1. Streams -> Host <-> Host edges
    for s in &index.streams {
        let bytes = s.bytes_a2b.saturating_add(s.bytes_b2a);
        let pkts = s.packet_count as u64;
        let frame_no = Some(s.first_pkt.saturating_add(1));
        let a = acc.touch_host(
            &s.src_ip.to_string(),
            bytes,
            pkts,
            Severity::Low,
            0,
            Some(s.id),
            frame_no,
        );
        let b = acc.touch_host(
            &s.dst_ip.to_string(),
            bytes,
            pkts,
            Severity::Low,
            0,
            Some(s.id),
            frame_no,
        );
        if let (Some(ka), Some(kb)) = (a, b) {
            let rel = s.app_proto.as_deref().unwrap_or(match s.proto {
                TransportProto::Tcp => "TCP",
                TransportProto::Udp => "UDP",
                TransportProto::Icmp => "ICMP",
                TransportProto::Other(_) => "Other",
            });
            acc.touch_edge(
                &ka,
                &kb,
                rel,
                bytes.max(pkts),
                pkts,
                false,
                Some(s.id),
                frame_no,
            );
        }
    }

    // 2. HTTP transactions -> Host <-> Domain
    for tx in input.http_txns {
        if tx.host.trim().is_empty() {
            continue;
        }
        let frame_no = tx.request_frame.map(|f| f.saturating_add(1));
        let bytes = tx.req_body.len().saturating_add(tx.resp_body.len()) as u64;
        if let Some((src, dst, fallback_frame)) = stream_endpoints(index, tx.stream_id) {
            let fn_opt = frame_no.or(Some(fallback_frame));
            let dom_key = acc.touch_domain(
                &tx.host,
                bytes,
                1,
                Severity::Low,
                0,
                Some(tx.stream_id),
                fn_opt,
                DomainSource::Http,
            );
            let src_key = acc.touch_host(&src, 0, 0, Severity::Low, 0, Some(tx.stream_id), fn_opt);
            let dst_key = acc.touch_host(&dst, 0, 0, Severity::Low, 0, Some(tx.stream_id), fn_opt);
            if let Some(dk) = dom_key {
                if let Some(sk) = src_key {
                    acc.touch_edge(
                        &sk,
                        &dk,
                        "HTTP",
                        bytes.max(1),
                        1,
                        false,
                        Some(tx.stream_id),
                        fn_opt,
                    );
                }
                if let Some(dk2) = dst_key {
                    acc.touch_edge(
                        &dk2,
                        &dk,
                        "HTTP",
                        bytes.max(1),
                        1,
                        false,
                        Some(tx.stream_id),
                        fn_opt,
                    );
                }
            }
        }
    }

    // 3. Packet metadata fallback for DNS qnames, TLS SNIs, JA3/JA3S
    for (&pkt_idx, meta) in &index.meta {
        let frame_no = Some(pkt_idx.saturating_add(1));
        let rec = index.packets.get(pkt_idx as usize);
        let sid = rec.map(|r| r.stream_id).filter(|&id| id != NO_STREAM);
        let eps = index.packet_endpoints_with_fallback(pkt_idx as usize);
        let (src_key, dst_key) = if let Some((s, d)) = eps {
            (
                acc.touch_host(&s.to_string(), 0, 0, Severity::Low, 0, sid, frame_no),
                acc.touch_host(&d.to_string(), 0, 0, Severity::Low, 0, sid, frame_no),
            )
        } else {
            (None, None)
        };
        if let Some(ref qname) = meta.dns_qname
            && let Some(dk) = acc.touch_domain(
                qname,
                0,
                1,
                Severity::Low,
                0,
                sid,
                frame_no,
                DomainSource::Dns,
            )
        {
            if let Some(ref sk) = src_key {
                acc.touch_edge(sk, &dk, "DNS", 1, 1, false, sid, frame_no);
            }
            if let Some(ref d2) = dst_key {
                acc.touch_edge(d2, &dk, "DNS", 1, 1, false, sid, frame_no);
            }
        }
        if let Some(ref sni) = meta.tls_sni
            && let Some(dk) = acc.touch_domain(
                sni,
                0,
                1,
                Severity::Low,
                0,
                sid,
                frame_no,
                DomainSource::Tls,
            )
        {
            if let Some(ref sk) = src_key {
                acc.touch_edge(sk, &dk, "TLS", 1, 1, false, sid, frame_no);
            }
            if let Some(ref ja3) = meta.tls_ja3
                && let Some(jk) = acc.touch_ja3(ja3, false, 1, Severity::Low, 0, sid, frame_no)
            {
                acc.touch_edge(&jk, &dk, "TLS", 1, 1, false, sid, frame_no);
                if let Some(ref sk) = src_key {
                    acc.touch_edge(sk, &jk, "TLS", 1, 1, false, sid, frame_no);
                }
            }
        } else if let Some(ref ja3) = meta.tls_ja3
            && let Some(jk) = acc.touch_ja3(ja3, false, 1, Severity::Low, 0, sid, frame_no)
            && let Some(ref sk) = src_key
        {
            acc.touch_edge(sk, &jk, "TLS", 1, 1, false, sid, frame_no);
        }
        if let Some(ref ja3s) = meta.tls_ja3s
            && let Some(jk) = acc.touch_ja3(ja3s, true, 1, Severity::Low, 0, sid, frame_no)
            && let Some(ref sk) = src_key
        {
            acc.touch_edge(sk, &jk, "TLS", 1, 1, false, sid, frame_no);
        }
    }

    // 4. TLS summary enrichment (JA3/JA3S/SNI)
    if let Some(tls) = input.tls_summary {
        for entry in &tls.ja3_top {
            let sid = entry.sample_stream_ids.first().copied();
            let fno = (entry.first_frame > 0).then_some(entry.first_frame);
            if let Some(jk) =
                acc.touch_ja3(&entry.value, false, entry.count, Severity::Low, 0, sid, fno)
            {
                for ip in entry.sample_ips.iter().take(8) {
                    if let Some(hk) = acc.touch_host(ip, 0, 0, Severity::Low, 0, sid, fno) {
                        acc.touch_edge(&hk, &jk, "TLS", entry.count, entry.count, false, sid, fno);
                    }
                }
                for sni in entry.sample_snis.iter().take(8) {
                    if let Some(dk) =
                        acc.touch_domain(sni, 0, 0, Severity::Low, 0, sid, fno, DomainSource::Tls)
                    {
                        acc.touch_edge(&jk, &dk, "TLS", entry.count, entry.count, false, sid, fno);
                    }
                }
            }
        }
        for entry in &tls.ja3s_top {
            let sid = entry.sample_stream_ids.first().copied();
            let fno = (entry.first_frame > 0).then_some(entry.first_frame);
            if let Some(jk) =
                acc.touch_ja3(&entry.value, true, entry.count, Severity::Low, 0, sid, fno)
            {
                for ip in entry.sample_ips.iter().take(8) {
                    if let Some(hk) = acc.touch_host(ip, 0, 0, Severity::Low, 0, sid, fno) {
                        acc.touch_edge(&hk, &jk, "TLS", entry.count, entry.count, false, sid, fno);
                    }
                }
            }
        }
        for entry in &tls.sni_top {
            let sid = entry.sample_stream_ids.first().copied();
            let fno = (entry.first_frame > 0).then_some(entry.first_frame);
            if let Some(dk) = acc.touch_domain(
                &entry.value,
                0,
                entry.count,
                Severity::Low,
                0,
                sid,
                fno,
                DomainSource::Tls,
            ) {
                for ip in entry.sample_ips.iter().take(8) {
                    if let Some(hk) = acc.touch_host(ip, 0, 0, Severity::Low, 0, sid, fno) {
                        acc.touch_edge(&hk, &dk, "TLS", entry.count, entry.count, false, sid, fno);
                    }
                }
            }
        }
    }

    // 5. Extracted artifacts -> Host <-> Artifact
    for art in input.artifacts {
        let risk = if art.risks.iter().any(|r| {
            matches!(
                r,
                ArtifactRisk::Executable | ArtifactRisk::PolyglotTail | ArtifactRisk::EmbeddedMagic
            )
        }) {
            Severity::High
        } else if !art.risks.is_empty() {
            Severity::Medium
        } else {
            Severity::Low
        };
        let sha_prefix = art.sha256.get(..8).unwrap_or(&art.sha256);
        let short_name = truncate_label(&sanitize_terminal_inline(&art.filename), 20);
        let label = format!("{short_name} ({sha_prefix})");
        let frame_no = stream_endpoints(index, art.stream_id).map(|(_, _, f)| f);
        let filter = if let Some(ord) = index.proto_stream_ord_for(art.stream_id) {
            let field = match find_stream(index, art.stream_id).map(|s| s.proto) {
                Some(TransportProto::Udp) => "udp.stream",
                _ => "tcp.stream",
            };
            format!("{field} == {ord}")
        } else {
            String::new()
        };
        let alert_inc = u32::from(!art.risks.is_empty());
        if let Some(ak) = acc.touch_node(
            GraphNodeKind::Artifact,
            &art.sha256,
            &label,
            art.size as u64,
            1,
            risk,
            alert_inc,
            Some(art.stream_id),
            frame_no,
            filter,
        ) && let Some((src, dst, fno)) = stream_endpoints(index, art.stream_id)
        {
            let has_alert = !art.risks.is_empty();
            if let Some(sk) =
                acc.touch_host(&src, 0, 0, risk, alert_inc, Some(art.stream_id), Some(fno))
            {
                acc.touch_edge(
                    &sk,
                    &ak,
                    "Artifact",
                    art.size.max(1) as u64,
                    1,
                    has_alert,
                    Some(art.stream_id),
                    Some(fno),
                );
            }
            if let Some(dk) =
                acc.touch_host(&dst, 0, 0, Severity::Low, 0, Some(art.stream_id), Some(fno))
            {
                acc.touch_edge(
                    &dk,
                    &ak,
                    "Artifact",
                    art.size.max(1) as u64,
                    1,
                    has_alert,
                    Some(art.stream_id),
                    Some(fno),
                );
            }
        }
    }

    // 6. Alert enrichment
    for f in input.web_findings {
        acc.flag_stream_alert(index, f.stream_id, f.severity);
    }
    for f in input.webshell_findings {
        acc.flag_stream_alert(index, f.stream_id, confidence_to_severity(f.confidence));
        if !f.host.is_empty() {
            let sev = confidence_to_severity(f.confidence);
            acc.touch_domain(
                &f.host,
                0,
                0,
                sev,
                1,
                Some(f.stream_id),
                f.frame_number,
                DomainSource::Http,
            );
        }
    }
    for f in input.tunnel_findings {
        acc.flag_stream_alert(index, f.stream_id, confidence_to_severity(f.confidence));
    }
    if let Some(intel) = input.intel {
        for ep in &intel.endpoints {
            if ep.alerts.total() > 0 || ep.risk_level >= Severity::Medium {
                acc.touch_host(
                    &ep.ip,
                    0,
                    0,
                    ep.risk_level,
                    ep.alerts.total().min(u32::MAX as usize) as u32,
                    ep.sample_stream_id,
                    ep.first_frame,
                );
            }
        }
        for bc in &intel.beacons {
            let sk = acc.touch_host(
                &bc.src_ip,
                0,
                0,
                bc.severity,
                1,
                Some(bc.sample_stream_id),
                Some(bc.first_frame),
            );
            let dk = acc.touch_host(
                &bc.dst_ip,
                0,
                0,
                bc.severity,
                1,
                Some(bc.sample_stream_id),
                Some(bc.first_frame),
            );
            if let (Some(a), Some(b)) = (sk, dk) {
                acc.touch_edge(
                    &a,
                    &b,
                    "Alert",
                    1,
                    bc.sample_count as u64,
                    true,
                    Some(bc.sample_stream_id),
                    Some(bc.first_frame),
                );
            }
        }
        for sc in &intel.scans {
            acc.touch_host(
                &sc.src_ip,
                0,
                0,
                sc.severity,
                1,
                Some(sc.sample_stream_id),
                Some(sc.first_frame),
            );
        }
    }
    if let Some(auth) = input.auth_lateral {
        for g in &auth.groups {
            if g.is_bruteforce || g.compromised_suspected {
                let sev = if g.compromised_suspected {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let sk = acc.touch_host(&g.src_ip, 0, 0, sev, 1, None, Some(g.first_frame));
                let dk = acc.touch_host(&g.dst_ip, 0, 0, sev, 1, None, Some(g.first_frame));
                if let (Some(a), Some(b)) = (sk, dk) {
                    acc.touch_edge(
                        &a,
                        &b,
                        "Auth",
                        g.attempts.max(1),
                        g.attempts,
                        true,
                        None,
                        Some(g.first_frame),
                    );
                }
            }
        }
        for h in &auth.lateral_hints {
            let sk = acc.touch_host(
                &h.src_ip,
                0,
                0,
                Severity::High,
                1,
                None,
                Some(h.first_frame),
            );
            for target in h.targets.iter().take(8) {
                let dk =
                    acc.touch_host(target, 0, 0, Severity::Medium, 1, None, Some(h.first_frame));
                if let (Some(a), Some(b)) = (&sk, dk) {
                    acc.touch_edge(a, &b, "Auth", 1, 1, true, None, Some(h.first_frame));
                }
            }
        }
    }
    if let Some(dns) = input.dns_deep {
        for nx in &dns.nxdomain_bursts {
            let sk = acc.touch_host(
                &nx.src_ip,
                0,
                0,
                Severity::High,
                1,
                None,
                Some(nx.first_frame),
            );
            let dk = acc.touch_domain(
                &nx.parent_domain,
                0,
                nx.total_queries,
                Severity::High,
                1,
                None,
                Some(nx.first_frame),
                DomainSource::Dns,
            );
            if let (Some(a), Some(b)) = (sk, dk) {
                acc.touch_edge(
                    &a,
                    &b,
                    "DNS",
                    nx.nxdomain_count.max(1),
                    nx.total_queries,
                    true,
                    None,
                    Some(nx.first_frame),
                );
            }
        }
        for dga in &dns.dga_candidates {
            acc.touch_domain(
                &dga.domain,
                0,
                dga.query_count,
                Severity::High,
                1,
                None,
                Some(dga.first_frame),
                DomainSource::Dns,
            );
        }
        for ff in &dns.fast_flux_domains {
            acc.touch_domain(
                &ff.domain,
                0,
                ff.answer_count,
                Severity::High,
                1,
                None,
                Some(ff.first_frame),
                DomainSource::Dns,
            );
        }
        for doh in &dns.doh_dot_endpoints {
            let sk = acc.touch_host(
                &doh.src_ip,
                0,
                0,
                Severity::Medium,
                1,
                doh.stream_id,
                Some(doh.first_frame),
            );
            let dk = acc.touch_host(
                &doh.dst_ip,
                0,
                0,
                Severity::Medium,
                1,
                doh.stream_id,
                Some(doh.first_frame),
            );
            if let (Some(a), Some(b)) = (sk, dk) {
                acc.touch_edge(
                    &a,
                    &b,
                    "DNS",
                    doh.hit_count.max(1),
                    doh.hit_count,
                    true,
                    doh.stream_id,
                    Some(doh.first_frame),
                );
            }
        }
    }
    if let Some(mail) = input.mail {
        for msg in &mail.messages {
            let has_risk = !msg.risk_reasons.is_empty();
            let sev = if msg.risk_score >= 60 {
                Severity::High
            } else if has_risk {
                Severity::Medium
            } else {
                Severity::Low
            };
            if let Some((src, dst, fno)) = stream_endpoints(index, msg.stream_id) {
                let sk = acc.touch_host(
                    &src,
                    0,
                    0,
                    sev,
                    u32::from(has_risk),
                    Some(msg.stream_id),
                    Some(fno),
                );
                let dk = acc.touch_host(
                    &dst,
                    0,
                    0,
                    sev,
                    u32::from(has_risk),
                    Some(msg.stream_id),
                    Some(fno),
                );
                if let (Some(a), Some(b)) = (sk, dk) {
                    acc.touch_edge(
                        &a,
                        &b,
                        "Mail",
                        1,
                        1,
                        has_risk,
                        Some(msg.stream_id),
                        Some(fno),
                    );
                }
            }
        }
    }

    // 7. Trim nodes deterministically by (has_alert desc, risk desc, alert_count desc, bytes desc, packets desc, key asc)
    let mut ranked_nodes: Vec<RawNode> = acc.nodes.into_values().collect();
    ranked_nodes.sort_by(|a, b| {
        (b.alert_count > 0)
            .cmp(&(a.alert_count > 0))
            .then_with(|| b.risk_level.cmp(&a.risk_level))
            .then_with(|| b.alert_count.cmp(&a.alert_count))
            .then_with(|| b.traffic_bytes.cmp(&a.traffic_bytes))
            .then_with(|| b.packet_count.cmp(&a.packet_count))
            .then_with(|| a.key.cmp(&b.key))
    });
    let nodes_truncated = acc.raw_nodes_capped || ranked_nodes.len() > MAX_GRAPH_NODES;
    ranked_nodes.truncate(MAX_GRAPH_NODES);

    let mut key_to_id: HashMap<String, u32> = HashMap::with_capacity(ranked_nodes.len());
    let mut nodes: Vec<GraphNode> = Vec::with_capacity(ranked_nodes.len());
    for (idx, rn) in ranked_nodes.into_iter().enumerate() {
        let id = idx as u32;
        key_to_id.insert(rn.key.clone(), id);
        nodes.push(GraphNode {
            id,
            kind: rn.kind,
            key: rn.key,
            label: rn.label,
            risk_level: rn.risk_level,
            alert_count: rn.alert_count,
            traffic_bytes: rn.traffic_bytes,
            packet_count: rn.packet_count,
            sample_frame_no: rn.sample_frame_no,
            sample_stream_id: rn.sample_stream_id,
            filter_expr: rn.filter_expr,
            x: 0.5,
            y: 0.5,
        });
    }

    // 8. Filter edges to surviving nodes and trim deterministically to MAX_GRAPH_EDGES
    let mut ranked_edges: Vec<(u32, u32, RawEdge)> = acc
        .edges
        .into_values()
        .filter_map(|re| {
            let from = *key_to_id.get(&re.from_key)?;
            let to = *key_to_id.get(&re.to_key)?;
            Some((from, to, re))
        })
        .collect();
    ranked_edges.sort_by(|a, b| {
        b.2.has_alert
            .cmp(&a.2.has_alert)
            .then_with(|| b.2.weight.cmp(&a.2.weight))
            .then_with(|| b.2.packet_count.cmp(&a.2.packet_count))
            .then_with(|| a.2.relation.cmp(&b.2.relation))
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    let edges_truncated = acc.raw_edges_capped || ranked_edges.len() > MAX_GRAPH_EDGES;
    ranked_edges.truncate(MAX_GRAPH_EDGES);

    let edges: Vec<GraphEdge> = ranked_edges
        .into_iter()
        .map(|(from, to, re)| GraphEdge {
            from,
            to,
            relation: re.relation,
            weight: re.weight,
            packet_count: re.packet_count,
            has_alert: re.has_alert,
            sample_stream_id: re.sample_stream_id,
            sample_frame_no: re.sample_frame_no,
        })
        .collect();

    // 9. Deterministic clustered placement + bounded spring refinement (zero RNG)
    compute_deterministic_layout(&mut nodes, &edges);

    CorrelationGraph {
        nodes,
        edges,
        nodes_truncated,
        edges_truncated,
        total_nodes_seen: acc.total_nodes_seen,
        total_edges_seen: acc.total_edges_seen,
    }
}

fn compute_deterministic_layout(nodes: &mut [GraphNode], edges: &[GraphEdge]) {
    let n = nodes.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        nodes[0].x = 0.5;
        nodes[0].y = 0.5;
        return;
    }

    // Group node indices by kind for clean initial cluster placement.
    let mut hosts = Vec::new();
    let mut domains = Vec::new();
    let mut ja3s = Vec::new();
    let mut arts = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        match node.kind {
            GraphNodeKind::Host => hosts.push(i),
            GraphNodeKind::Domain => domains.push(i),
            GraphNodeKind::Ja3 => ja3s.push(i),
            GraphNodeKind::Artifact => arts.push(i),
        }
    }

    let place_ring =
        |nodes: &mut [GraphNode], idxs: &[usize], cx: f32, cy: f32, rx: f32, ry: f32| {
            if idxs.is_empty() {
                return;
            }
            if idxs.len() == 1 {
                nodes[idxs[0]].x = cx;
                nodes[idxs[0]].y = cy;
                return;
            }
            let step = std::f32::consts::TAU / idxs.len() as f32;
            for (pos, &ni) in idxs.iter().enumerate() {
                let angle = -std::f32::consts::FRAC_PI_2 + step * pos as f32;
                let ring_scale = if idxs.len() > 24 && pos % 2 == 1 {
                    0.72
                } else {
                    1.0
                };
                nodes[ni].x = cx + angle.cos() * rx * ring_scale;
                nodes[ni].y = cy + angle.sin() * ry * ring_scale;
            }
        };

    place_ring(nodes, &hosts, 0.50, 0.50, 0.22, 0.22);
    place_ring(nodes, &domains, 0.78, 0.28, 0.14, 0.16);
    place_ring(nodes, &ja3s, 0.78, 0.74, 0.14, 0.15);
    place_ring(nodes, &arts, 0.18, 0.50, 0.11, 0.26);

    // Bounded Fruchterman-Reingold refinement.
    let area = 1.0f32;
    let k = (area / n as f32).sqrt().max(0.06);
    let iters = MAX_GRAPH_LAYOUT_ITERS.min(if n > 120 { 30 } else { 45 });
    let mut dx = vec![0.0f32; n];
    let mut dy = vec![0.0f32; n];

    for iter in 0..iters {
        dx.fill(0.0);
        dy.fill(0.0);

        for i in 0..n {
            for j in (i + 1)..n {
                let mut vx = nodes[i].x - nodes[j].x;
                let mut vy = nodes[i].y - nodes[j].y;
                if vx == 0.0 && vy == 0.0 {
                    // Deterministic epsilon separation for coincident nodes.
                    let angle = (i as f32 * 2.399_963) + (j as f32 * 0.618_034);
                    vx = angle.cos() * 0.001;
                    vy = angle.sin() * 0.001;
                }
                let dist_sq = (vx * vx + vy * vy).max(0.000_05);
                let dist = dist_sq.sqrt();
                let rep = (k * k) / dist * 0.45;
                let fx = (vx / dist) * rep;
                let fy = (vy / dist) * rep;
                dx[i] += fx;
                dy[i] += fy;
                dx[j] -= fx;
                dy[j] -= fy;
            }
        }

        for e in edges {
            let u = e.from as usize;
            let v = e.to as usize;
            if u >= n || v >= n || u == v {
                continue;
            }
            let vx = nodes[v].x - nodes[u].x;
            let vy = nodes[v].y - nodes[u].y;
            let dist = (vx * vx + vy * vy).sqrt().max(0.0005);
            let att = (dist * dist) / k * 0.35;
            let fx = (vx / dist) * att;
            let fy = (vy / dist) * att;
            dx[u] += fx;
            dy[u] += fy;
            dx[v] -= fx;
            dy[v] -= fy;
        }

        let temp = 0.08 * (1.0 - iter as f32 / iters as f32).max(0.05);
        for i in 0..n {
            // Gentle centering gravity to keep disconnected islands inside frame.
            dx[i] += (0.5 - nodes[i].x) * 0.04;
            dy[i] += (0.5 - nodes[i].y) * 0.04;
            let disp = (dx[i] * dx[i] + dy[i] * dy[i]).sqrt();
            if disp > 0.0001 {
                let step = disp.min(temp);
                nodes[i].x = (nodes[i].x + dx[i] / disp * step).clamp(0.05, 0.95);
                nodes[i].y = (nodes[i].y + dy[i] / disp * step).clamp(0.05, 0.95);
            }
        }
    }

    // Normalize final bounding box cleanly into [0.07, 0.93].
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for node in nodes.iter() {
        min_x = min_x.min(node.x);
        max_x = max_x.max(node.x);
        min_y = min_y.min(node.y);
        max_y = max_y.max(node.y);
    }
    let raw_span_x = max_x - min_x;
    let raw_span_y = max_y - min_y;
    for node in nodes.iter_mut() {
        node.x = if raw_span_x < 0.001 {
            0.50
        } else {
            0.07 + ((node.x - min_x) / raw_span_x) * 0.86
        };
        node.y = if raw_span_y < 0.001 {
            0.50
        } else {
            0.07 + ((node.y - min_y) / raw_span_y) * 0.86
        };
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{CaptureFormat, CaptureStats, StreamSummary};

    fn synthetic_index(stream_count: usize) -> CaptureIndex {
        let mut streams = Vec::with_capacity(stream_count);
        for i in 0..stream_count {
            let b = (i / 250) as u8;
            let c = (i % 250) as u8;
            let dst: IpAddr = format!("10.20.{b}.{c}").parse().unwrap();
            streams.push(StreamSummary {
                id: i as u32,
                proto_stream_ord: i as u32,
                proto: TransportProto::Tcp,
                src_ip: "192.168.1.10".parse().unwrap(),
                dst_ip: dst,
                src_port: 50000 + (i % 1000) as u16,
                dst_port: 443,
                packet_count: 4,
                bytes_a2b: 200,
                bytes_b2a: 300,
                first_pkt: i as u32,
                last_pkt: i as u32,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            });
        }
        CaptureIndex {
            path: PathBuf::from("synthetic.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: Vec::new(),
            dir_b2a: Vec::new(),
            streams,
            meta: HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            stream_packets: Vec::new(),
            ts_missing: Vec::new(),
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 1024 * 1024,
        }
    }

    #[test]
    fn bounds_and_prioritizes_alerted_nodes() {
        let idx = synthetic_index(260);
        let findings = vec![WebFinding {
            stream_id: 255,
            frame_number: Some(256),
            method: "GET".to_string(),
            path: "/test".to_string(),
            status: Some(200),
            location: "query".to_string(),
            category: crate::web_audit::WebVulnCategory::Sqli,
            severity: Severity::Critical,
            rule: "synthetic".to_string(),
            raw_excerpt: "1".to_string(),
            decoded_excerpt: "1".to_string(),
            decode_chain: Vec::new(),
        }];
        let input = GraphBuildInput {
            web_findings: &findings,
            ..GraphBuildInput::from_index(&idx)
        };
        let g = build_correlation_graph(&input);
        assert!(g.nodes.len() <= MAX_GRAPH_NODES);
        assert!(g.edges.len() <= MAX_GRAPH_EDGES);
        assert!(g.nodes_truncated);
        assert!(g.total_nodes_seen > MAX_GRAPH_NODES);
        // Stream 255 target IP must be retained because it has a Critical alert.
        assert!(
            g.nodes
                .iter()
                .any(|n| n.label == "10.20.1.5" && n.alert_count > 0)
        );
        // Deterministic coordinates in [0.07, 0.93]
        for node in &g.nodes {
            assert!(node.x.is_finite() && node.x >= 0.05 && node.x <= 0.95);
            assert!(node.y.is_finite() && node.y >= 0.05 && node.y <= 0.95);
        }
        // Re-running yields byte-identical coordinates.
        let g2 = build_correlation_graph(&input);
        assert_eq!(g, g2);
    }

    #[test]
    fn collinear_layout_centers_at_half() {
        let mut nodes = vec![
            GraphNode {
                id: 0,
                kind: GraphNodeKind::Host,
                key: "host:10.0.0.1".to_string(),
                label: "10.0.0.1".to_string(),
                risk_level: Severity::Low,
                alert_count: 0,
                traffic_bytes: 10,
                packet_count: 1,
                sample_frame_no: Some(1),
                sample_stream_id: None,
                filter_expr: "ip.addr == 10.0.0.1".to_string(),
                x: 0.5,
                y: 0.5,
            },
            GraphNode {
                id: 1,
                kind: GraphNodeKind::Host,
                key: "host:10.0.0.2".to_string(),
                label: "10.0.0.2".to_string(),
                risk_level: Severity::Low,
                alert_count: 0,
                traffic_bytes: 10,
                packet_count: 1,
                sample_frame_no: Some(2),
                sample_stream_id: None,
                filter_expr: "ip.addr == 10.0.0.2".to_string(),
                x: 0.5,
                y: 0.5,
            },
        ];
        // Both nodes placed vertically along x = 0.50 -> span_x == 0 -> x must stay centered at 0.50.
        compute_deterministic_layout(&mut nodes, &[]);
        for node in &nodes {
            assert!(
                (node.x - 0.50).abs() < 1e-4,
                "expected collinear x centered at 0.50, got {}",
                node.x
            );
        }
    }

    #[test]
    fn sparse_stream_id_alert_attribution() {
        let mut idx = synthetic_index(1);
        idx.streams[0].id = 42;
        idx.streams[0].proto_stream_ord = 7;
        idx.streams[0].src_ip = "10.9.0.1".parse().unwrap();
        idx.streams[0].dst_ip = "10.9.0.2".parse().unwrap();
        let findings = vec![WebFinding {
            stream_id: 42,
            frame_number: Some(1),
            method: "GET".to_string(),
            path: "/boom".to_string(),
            status: Some(200),
            location: "query".to_string(),
            category: crate::web_audit::WebVulnCategory::Sqli,
            severity: Severity::High,
            rule: "sparse-id".to_string(),
            raw_excerpt: "1".to_string(),
            decoded_excerpt: "1".to_string(),
            decode_chain: Vec::new(),
        }];
        let input = GraphBuildInput {
            web_findings: &findings,
            ..GraphBuildInput::from_index(&idx)
        };
        let g = build_correlation_graph(&input);
        assert!(
            g.nodes
                .iter()
                .any(|n| n.label == "10.9.0.1" && n.alert_count > 0)
        );
        assert!(
            g.nodes
                .iter()
                .any(|n| n.label == "10.9.0.2" && n.alert_count > 0)
        );
        assert!(g.edges.iter().any(|e| e.has_alert));
    }

    #[test]
    fn normalize_domain_strips_ports_ipv6_and_control_chars() {
        assert_eq!(normalize_domain("[::1]:8080"), None);
        assert_eq!(normalize_domain("[2001:db8::1]:443"), None);
        assert_eq!(normalize_domain("10.0.0.1:8080"), None);
        assert_eq!(normalize_domain("192.168.1.5"), None);
        assert_eq!(
            normalize_domain("example.com.:8080"),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_domain("localhost:8080"),
            Some("localhost".to_string())
        );
        assert_eq!(normalize_domain("  "), None);
        let sanitized = normalize_domain("bad.example\x1b[31m:443").unwrap();
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.starts_with("bad.example"));
    }
}
