//! M3 Threat Intelligence & Correlation:
//! - Endpoint Risk Dashboard (upload/download ratio, fanout/scan cardinality, 4xx/5xx ratio, alert stacking)
//! - Improved RITA-style Beacon / Heartbeat Periodicity (`MADM / Median` normalized jitter, multi-timescale buckets, pulse points)
//! - Anomalies: Port/Host scans, Long connections, Rare SNI, Non-standard port protocol mismatch
//! - Causal offline Storyline (stage ordering, bidirectional frame/stream links, Markdown/JSON export)

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::ctf::{DnsCovertChannel, IcmpCovertResult, SqlBlindResult};
use crate::extract::{ArtifactRisk, ExtractedArtifact};
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, CaptureStats, TransportProto};
use crate::search::{ClueHit, ClueKind};
use crate::web_audit::{Severity, WebFinding, WebVulnCategory};
use crate::webshell::{TunnelFinding, WebshellConfidence, WebshellFamily, WebshellFinding};

pub const MAX_ENDPOINT_ROWS: usize = 512;
pub const MAX_BEACON_CANDIDATES: usize = 256;
pub const MAX_BEACON_PULSE_POINTS: usize = 128;
pub const MAX_SCAN_FINDINGS: usize = 128;
pub const MAX_LONG_CONNS: usize = 128;
pub const MAX_RARE_SNIS: usize = 128;
pub const MAX_PORT_MISMATCHES: usize = 128;
pub const MAX_STORYLINE_EVENTS: usize = 1000;
pub const MAX_STORYLINE_CLUES: usize = 60;
pub const MAX_STORYLINE_TOP_LIST: usize = 15;
pub const MAX_BEACON_SAMPLES_PER_KEY: usize = 512;
pub const MAX_BEACON_STREAM_KEYS: usize = 131_072;
pub const MAX_PACKET_FALLBACK_PACKETS: usize = 200_000;
pub const MAX_TRACKED_SNIS: usize = 65_536;
pub const MAX_INTEL_ENDPOINTS: usize = 16_384;
pub const MAX_SCAN_TRACKERS: usize = 16_384;
pub const MAX_TRACKER_ITEMS: usize = 4_096;
pub const BEACON_FILTER_LEN: usize = 131_072;
pub const BEACON_STREAM_MIN_SAMPLES: u8 = 4;
pub const BEACON_PACKET_MIN_SAMPLES: u8 = 6;
const LONG_CONN_THRESHOLD_MS: u64 = 60_000;

/// Internal resource limits for intel analysis; tests override these to verify
/// truncation paths deterministically without allocating millions of flows (M13-01).
#[derive(Clone, Copy)]
struct IntelLimits {
    max_beacon_stream_keys: usize,
    max_beacon_samples_per_key: usize,
    max_packet_fallback_packets: usize,
    beacon_filter_len: usize,
    beacon_stream_min_samples: u8,
    beacon_packet_min_samples: u8,
    max_tracked_snis: usize,
    max_intel_endpoints: usize,
    max_scan_trackers: usize,
    max_tracker_items: usize,
}

impl IntelLimits {
    const DEFAULT: Self = Self {
        max_beacon_stream_keys: MAX_BEACON_STREAM_KEYS,
        max_beacon_samples_per_key: MAX_BEACON_SAMPLES_PER_KEY,
        max_packet_fallback_packets: MAX_PACKET_FALLBACK_PACKETS,
        beacon_filter_len: BEACON_FILTER_LEN,
        beacon_stream_min_samples: BEACON_STREAM_MIN_SAMPLES,
        beacon_packet_min_samples: BEACON_PACKET_MIN_SAMPLES,
        max_tracked_snis: MAX_TRACKED_SNIS,
        max_intel_endpoints: MAX_INTEL_ENDPOINTS,
        max_scan_trackers: MAX_SCAN_TRACKERS,
        max_tracker_items: MAX_TRACKER_ITEMS,
    };
}

/// Fixed-size two-hash counting filter (256 KiB at default `BEACON_FILTER_LEN`) to
/// pre-screen beacon keys with zero false negatives so one-shot noise streams never
/// evict later C2 flows (M12-01).
struct BeaconKeyFilter {
    t1: Vec<u8>,
    t2: Vec<u8>,
    mask: usize,
}

impl BeaconKeyFilter {
    fn new(len: usize) -> Self {
        debug_assert!(len.is_power_of_two() && len > 0);
        Self {
            t1: vec![0u8; len],
            t2: vec![0u8; len],
            mask: len - 1,
        }
    }

    fn indices(&self, key: &BeaconKey) -> (usize, usize) {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        let a = h.finish();
        let b = a.rotate_left(23).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        ((a as usize) & self.mask, (b as usize) & self.mask)
    }

    fn record(&mut self, key: &BeaconKey) {
        let (i1, i2) = self.indices(key);
        self.t1[i1] = self.t1[i1].saturating_add(1);
        self.t2[i2] = self.t2[i2].saturating_add(1);
    }

    fn maybe_at_least(&self, key: &BeaconKey, min_count: u8) -> bool {
        let (i1, i2) = self.indices(key);
        self.t1[i1] >= min_count && self.t2[i2] >= min_count
    }
}

fn collect_degradation_notes(
    packet_fallback_skipped: bool,
    beacon_samples_truncated: bool,
    beacon_keys_truncated: bool,
    beacons_truncated: bool,
    sni_truncated: bool,
) -> Vec<String> {
    let mut notes = Vec::new();
    if packet_fallback_skipped {
        notes.push(format!(
            "包数超过 {MAX_PACKET_FALLBACK_PACKETS}，已跳过包级心跳回退"
        ));
    }
    if beacon_samples_truncated {
        notes.push(format!(
            "部分长流样本达到 {MAX_BEACON_SAMPLES_PER_KEY} 上限已截断"
        ));
    }
    if beacon_keys_truncated {
        notes.push(format!(
            "心跳候选流键达到 {MAX_BEACON_STREAM_KEYS} 上限，部分新流键未纳入检测（大抓包可能漏检）"
        ));
    }
    if beacons_truncated {
        notes.push(format!(
            "心跳候选数量超过 {MAX_BEACON_CANDIDATES} 上限已截断"
        ));
    }
    if sni_truncated {
        notes.push(format!(
            "不同 SNI 达到 {MAX_TRACKED_SNIS} 上限，后续新 SNI 未纳入稀有度统计（先到先得）"
        ));
    }
    notes
}

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BeaconBucket {
    Fast,     // < 10s
    Medium,   // 10s .. < 60s
    Slow,     // 60s .. < 600s
    VerySlow, // >= 600s
}

impl BeaconBucket {
    pub fn from_median_ms(ms: f64) -> Self {
        if ms < 10_000.0 {
            Self::Fast
        } else if ms < 60_000.0 {
            Self::Medium
        } else if ms < 600_000.0 {
            Self::Slow
        } else {
            Self::VerySlow
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Fast => "快速 (<10s)",
            Self::Medium => "中频 (10-60s)",
            Self::Slow => "慢周期 (1-10m)",
            Self::VerySlow => "超慢 (≥10m)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BeaconPulse {
    /// Timestamp relative to capture start, in seconds.
    pub t_sec: f32,
    /// Associated stream/packet size in bytes.
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BeaconCandidate {
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub sample_count: usize,
    pub span_ms: u64,
    pub median_interval_ms: f64,
    pub mean_interval_ms: f64,
    pub madm_ms: f64,
    /// Normalized relative jitter (`MADM / Median`). Lower = more periodic.
    pub jitter_ratio: f64,
    pub size_cv: f64,
    pub bucket: BeaconBucket,
    /// Composite periodicity score `0.0..=1.0`.
    pub score: f32,
    pub severity: Severity,
    pub source: String, // "stream" or "packet"
    pub sample_stream_id: u32,
    pub first_frame: u32,
    #[serde(default)]
    pub note: Option<String>,
    pub pulses: Vec<BeaconPulse>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanFinding {
    pub src_ip: String,
    pub kind: String, // "垂直端口扫描" | "水平主机扫描"
    pub target: String,
    pub distinct_count: usize,
    pub sample_stream_id: u32,
    pub first_frame: u32,
    pub severity: Severity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LongConnFinding {
    pub stream_id: u32,
    pub endpoint: String,
    pub proto: String,
    pub duration_ms: u64,
    pub total_bytes: u64,
    pub packet_count: u32,
    pub first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RareSniFinding {
    pub sni: String,
    pub count: usize,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub stream_id: u32,
    pub frame_number: u32,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortMismatchFinding {
    pub stream_id: u32,
    pub endpoint: String,
    pub detected_proto: String,
    pub dst_port: u16,
    pub first_frame: u32,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AlertBreakdown {
    pub web: usize,
    pub webshell: usize,
    pub tunnel: usize,
    pub sqli_blind: usize,
    pub dns_covert: usize,
    pub icmp_covert: usize,
    pub beacon: usize,
    pub scan: usize,
    pub port_mismatch: usize,
}

impl AlertBreakdown {
    pub fn total(&self) -> usize {
        self.web
            + self.webshell
            + self.tunnel
            + self.sqli_blind
            + self.dns_covert
            + self.icmp_covert
            + self.beacon
            + self.scan
            + self.port_mismatch
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EndpointRisk {
    pub ip: String,
    pub risk_score: u32,
    pub risk_level: Severity,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub upload_download_ratio: f32,
    pub stream_count: usize,
    pub unique_peers: usize,
    pub unique_dst_ports: usize,
    pub http_total: usize,
    pub http_4xx: usize,
    pub http_5xx: usize,
    pub err_rate: f32,
    pub long_conn_count: usize,
    pub alerts: AlertBreakdown,
    pub reasons: Vec<String>,
    pub sample_stream_id: Option<u32>,
    pub first_frame: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IntelReport {
    pub endpoints: Vec<EndpointRisk>,
    pub total_endpoints: usize,
    pub endpoints_truncated: bool,
    pub beacons: Vec<BeaconCandidate>,
    #[serde(default)]
    pub total_beacons: usize,
    #[serde(default)]
    pub beacons_truncated: bool,
    #[serde(default)]
    pub packet_fallback_skipped: bool,
    #[serde(default)]
    pub beacon_samples_truncated: bool,
    #[serde(default)]
    pub beacon_keys_truncated: bool,
    pub scans: Vec<ScanFinding>,
    #[serde(default)]
    pub total_scans: usize,
    #[serde(default)]
    pub scans_truncated: bool,
    pub long_conns: Vec<LongConnFinding>,
    #[serde(default)]
    pub total_long_conns: usize,
    #[serde(default)]
    pub long_conns_truncated: bool,
    pub rare_snis: Vec<RareSniFinding>,
    #[serde(default)]
    pub total_rare_snis: usize,
    #[serde(default)]
    pub rare_snis_truncated: bool,
    #[serde(default)]
    pub sni_truncated: bool,
    #[serde(default)]
    pub endpoint_accumulator_truncated: bool,
    #[serde(default)]
    pub stream_tracker_truncated: bool,
    #[serde(default)]
    pub scan_accumulator_truncated: bool,
    #[serde(default)]
    pub tracker_items_truncated: bool,
    pub port_mismatches: Vec<PortMismatchFinding>,
    #[serde(default)]
    pub total_port_mismatches: usize,
    #[serde(default)]
    pub port_mismatches_truncated: bool,
}

impl IntelReport {
    /// Returns all active detection/capping degradation notices using core constants (M13-04).
    pub fn degradation_notes(&self) -> Vec<String> {
        let mut notes = collect_degradation_notes(
            self.packet_fallback_skipped,
            self.beacon_samples_truncated,
            self.beacon_keys_truncated,
            self.beacons_truncated,
            self.sni_truncated,
        );
        if self.endpoint_accumulator_truncated {
            notes.push(format!(
                "端点累加器达到 {MAX_INTEL_ENDPOINTS} 上限，后续新端点未纳入统计"
            ));
        }
        if self.stream_tracker_truncated {
            notes.push(format!(
                "流端点映射达到 {MAX_INTEL_ENDPOINTS} 上限，后续新流未纳入关联统计"
            ));
        }
        if self.scan_accumulator_truncated {
            notes.push(format!(
                "扫描跟踪器达到 {MAX_SCAN_TRACKERS} 上限，后续新扫描聚合未纳入检测"
            ));
        }
        if self.tracker_items_truncated {
            notes.push(format!(
                "端点/扫描内部集合达到 {MAX_TRACKER_ITEMS} 上限，部分目标/端口已截断"
            ));
        }
        notes
    }

    /// Returns only beacon-related degradation notices (for the Beacons GUI sub-tab).
    pub fn beacon_degradation_notes(&self) -> Vec<String> {
        collect_degradation_notes(
            self.packet_fallback_skipped,
            self.beacon_samples_truncated,
            self.beacon_keys_truncated,
            self.beacons_truncated,
            false,
        )
    }
}

// ---------------------------------------------------------------------------
// Storyline models
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StorylineStage {
    Recon,
    InitialAccess,
    Execution,
    Persistence,
    C2,
    Exfiltration,
    Clue,
}

impl StorylineStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Recon => "侦察扫描",
            Self::InitialAccess => "初始访问",
            Self::Execution => "命令执行",
            Self::Persistence => "持久化/落马",
            Self::C2 => "C2 与隧道",
            Self::Exfiltration => "数据外泄",
            Self::Clue => "线索/产物",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Recon,
            Self::InitialAccess,
            Self::Execution,
            Self::Persistence,
            Self::C2,
            Self::Exfiltration,
            Self::Clue,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackMapping {
    pub tactic: String,
    pub tactic_id: String,
    pub technique_id: String,
    pub technique_name: String,
    pub confidence: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorylineEvent {
    pub id: usize,
    pub stage: StorylineStage,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub stream_id: Option<u32>,
    pub frame_number: Option<u32>,
    pub ts_rel_ms: Option<i64>,
    pub source_module: String,
    #[serde(default)]
    pub attack_mappings: Vec<AttackMapping>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorylineReport {
    pub file: String,
    pub format: String,
    pub stats: CaptureStats,
    pub summary: String,
    pub top_endpoints: Vec<EndpointRisk>,
    pub beacons: Vec<BeaconCandidate>,
    pub scans: Vec<ScanFinding>,
    pub events: Vec<StorylineEvent>,
    pub total_events: usize,
    pub truncated: bool,
    #[serde(default)]
    pub total_clues: usize,
    #[serde(default)]
    pub clues_truncated: bool,
    #[serde(default)]
    pub top_lists_truncated: bool,
    #[serde(default)]
    pub packet_fallback_skipped: bool,
    #[serde(default)]
    pub beacon_samples_truncated: bool,
    #[serde(default)]
    pub beacon_keys_truncated: bool,
    #[serde(default)]
    pub beacons_truncated: bool,
    #[serde(default)]
    pub sni_truncated: bool,
    #[serde(default)]
    pub endpoint_accumulator_truncated: bool,
    #[serde(default)]
    pub stream_tracker_truncated: bool,
    #[serde(default)]
    pub scan_accumulator_truncated: bool,
    #[serde(default)]
    pub tracker_items_truncated: bool,
}

impl StorylineReport {
    /// Returns detection degradation notices carried over from `IntelReport` (M13-02).
    pub fn degradation_notes(&self) -> Vec<String> {
        let mut notes = collect_degradation_notes(
            self.packet_fallback_skipped,
            self.beacon_samples_truncated,
            self.beacon_keys_truncated,
            self.beacons_truncated,
            self.sni_truncated,
        );
        if self.endpoint_accumulator_truncated {
            notes.push("端点画像累积表已达上限，部分端点可能未纳入。".to_string());
        }
        if self.stream_tracker_truncated {
            notes.push("流心跳跟踪器达到上限，部分流未纳入周期检测。".to_string());
        }
        if self.scan_accumulator_truncated {
            notes.push("扫描检测累积器达到上限，部分源/目标未纳入统计。".to_string());
        }
        if self.tracker_items_truncated {
            notes.push("长连接/端口错配/异常跟踪条目达到上限，已截断输出。".to_string());
        }
        notes
    }
}

/// O(1) stream lookup by ID: direct index probe for dense captures, lazily
/// building an ID-index map only when sparse IDs break direct indexing.
struct StreamLookup<'a> {
    index: &'a CaptureIndex,
    sparse: Option<HashMap<u32, usize>>,
}

impl<'a> StreamLookup<'a> {
    fn new(index: &'a CaptureIndex) -> Self {
        Self {
            index,
            sparse: None,
        }
    }

    fn get(&mut self, stream_id: u32) -> Option<&'a crate::model::StreamSummary> {
        if let Some(st) = self.index.streams.get(stream_id as usize)
            && st.id == stream_id
        {
            return Some(st);
        }
        if self.sparse.is_none() {
            let mut map = HashMap::with_capacity(self.index.streams.len());
            for (ord, st) in self.index.streams.iter().enumerate() {
                map.insert(st.id, ord);
            }
            self.sparse = Some(map);
        }
        let ord = *self.sparse.as_ref()?.get(&stream_id)?;
        self.index.streams.get(ord)
    }
}

/// Strictly bounded Top-K collector maintaining exact `total` count while
/// keeping heap memory capped at `cap` items (M11-02).
///
/// The best item sorts as [`CmpOrdering::Less`], so the root of the max-heap is
/// the current worst element and replacements run in `O(log cap)` instead of a
/// full linear rescan (FW-18).
struct BoundedTopK<T, F> {
    items: Vec<T>,
    cap: usize,
    total: usize,
    cmp: F,
}

impl<T, F> BoundedTopK<T, F>
where
    F: Fn(&T, &T) -> CmpOrdering,
{
    fn new(cap: usize, cmp: F) -> Self {
        Self {
            items: Vec::with_capacity(cap.min(256)),
            cap,
            total: 0,
            cmp,
        }
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            if (self.cmp)(&self.items[idx], &self.items[parent]) == CmpOrdering::Greater {
                self.items.swap(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.items.len();
        loop {
            let left = idx * 2 + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let mut worst_child = left;
            if right < len
                && (self.cmp)(&self.items[right], &self.items[left]) == CmpOrdering::Greater
            {
                worst_child = right;
            }
            if (self.cmp)(&self.items[worst_child], &self.items[idx]) == CmpOrdering::Greater {
                self.items.swap(idx, worst_child);
                idx = worst_child;
            } else {
                break;
            }
        }
    }

    fn push(&mut self, item: T) {
        self.total += 1;
        if self.cap == 0 {
            return;
        }
        if self.items.len() < self.cap {
            self.items.push(item);
            let last = self.items.len() - 1;
            self.sift_up(last);
            return;
        }
        if (self.cmp)(&item, &self.items[0]) == CmpOrdering::Less {
            self.items[0] = item;
            self.sift_down(0);
        }
    }

    fn finish(mut self) -> (Vec<T>, usize, bool) {
        self.items.sort_by(&self.cmp);
        let truncated = self.total > self.items.len();
        (self.items, self.total, truncated)
    }
}

/// Bounded map that evicts the lowest-scored entry instead of permanently
/// rejecting later targets once the cap is reached (FW-18).
struct TrackedEntry<V> {
    value: V,
    seq: u64,
    version: u64,
}

struct EvictingMap<K, V, F> {
    map: HashMap<K, TrackedEntry<V>>,
    cap: usize,
    heap: BinaryHeap<Reverse<(u64, u64, u64, K)>>,
    next_seq: u64,
    score: F,
}

impl<K, V, F> EvictingMap<K, V, F>
where
    K: Clone + Eq + std::hash::Hash + Ord,
    F: Fn(&K, &V) -> u64,
{
    fn new(cap: usize, score: F) -> Self {
        Self {
            map: HashMap::new(),
            cap,
            heap: BinaryHeap::new(),
            next_seq: 0,
            score,
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key).map(|entry| &mut entry.value)
    }

    fn push_snapshot(&mut self, key: K, score: u64, seq: u64, version: u64) {
        self.heap.push(Reverse((score, seq, version, key)));
    }

    fn refresh(&mut self, key: &K) {
        let Some(entry) = self.map.get_mut(key) else {
            return;
        };
        entry.version += 1;
        let score = (self.score)(key, &entry.value);
        let seq = entry.seq;
        let version = entry.version;
        self.push_snapshot(key.clone(), score, seq, version);
    }

    fn peek_valid_min_score(&mut self) -> Option<u64> {
        loop {
            let (score, seq, version, key) = match self.heap.peek() {
                Some(Reverse((score, seq, version, key))) => (*score, *seq, *version, key.clone()),
                None => return None,
            };
            match self.map.get(&key) {
                Some(entry) if entry.seq == seq && entry.version == version => return Some(score),
                _ => {
                    let _ = self.heap.pop();
                }
            }
        }
    }

    fn pop_valid_min(&mut self) -> Option<(K, u64)> {
        loop {
            let Reverse((score, seq, version, key)) = self.heap.pop()?;
            match self.map.get(&key) {
                Some(entry) if entry.seq == seq && entry.version == version => {
                    return Some((key, score));
                }
                _ => continue,
            }
        }
    }

    fn insert_tracked(&mut self, key: K, value: V, score: u64) -> Option<&mut V> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let lookup_key = key.clone();
        self.map.insert(
            key.clone(),
            TrackedEntry {
                value,
                seq,
                version: 0,
            },
        );
        self.push_snapshot(key, score, seq, 0);
        self.map.get_mut(&lookup_key).map(|entry| &mut entry.value)
    }

    /// Insert a new value, evicting the lowest-scored tracked entry when the
    /// cap is reached. Returns `(value, inserted)`; `None` rejects the item.
    fn get_or_insert<M>(&mut self, key: K, make: M, truncated: &mut bool) -> Option<(&mut V, bool)>
    where
        M: FnOnce() -> V,
    {
        if self.map.contains_key(&key) {
            return self
                .map
                .get_mut(&key)
                .map(|entry| (&mut entry.value, false));
        }
        if self.cap == 0 {
            *truncated = true;
            return None;
        }
        let new_value = make();
        let new_score = (self.score)(&key, &new_value);
        if self.map.len() >= self.cap {
            *truncated = true;
            let victim_score = self.peek_valid_min_score()?;
            if new_score < victim_score {
                return None;
            }
            let (victim_key, _) = self.pop_valid_min()?;
            let _ = self.map.remove(&victim_key);
        }
        let value = self.insert_tracked(key, new_value, new_score)?;
        Some((value, true))
    }

    /// Insert a new value, preferentially evicting entries for which
    /// `should_evict` returns `true` even if the new entry initially scores
    /// lower (used for beacon groups whose first sample is short).
    fn get_or_insert_evicting<M, C>(
        &mut self,
        key: K,
        make: M,
        truncated: &mut bool,
        mut should_evict: C,
    ) -> Option<(&mut V, bool)>
    where
        M: FnOnce() -> V,
        C: FnMut(&K, &mut V) -> bool,
    {
        if self.map.contains_key(&key) {
            return self
                .map
                .get_mut(&key)
                .map(|entry| (&mut entry.value, false));
        }
        if self.cap == 0 {
            *truncated = true;
            return None;
        }
        let new_value = make();
        let new_score = (self.score)(&key, &new_value);
        if self.map.len() >= self.cap {
            *truncated = true;
            let max_attempts = self.map.len();
            let mut attempts = 0usize;
            let mut evicted = false;
            while attempts < max_attempts {
                let Some((victim_key, _)) = self.pop_valid_min() else {
                    break;
                };
                let Some(entry) = self.map.get_mut(&victim_key) else {
                    continue;
                };
                if should_evict(&victim_key, &mut entry.value) {
                    let _ = self.map.remove(&victim_key);
                    evicted = true;
                    break;
                }
                entry.version += 1;
                let seq = entry.seq;
                let version = entry.version;
                let score = (self.score)(&victim_key, &entry.value);
                self.push_snapshot(victim_key, score, seq, version);
                attempts += 1;
            }
            if !evicted {
                return None;
            }
        }
        let value = self.insert_tracked(key, new_value, new_score)?;
        Some((value, true))
    }

    fn into_pairs(self) -> impl Iterator<Item = (K, V)> {
        self.map.into_iter().map(|(key, entry)| (key, entry.value))
    }
}

// ---------------------------------------------------------------------------
// Math & helper utilities
// ---------------------------------------------------------------------------

fn median_f64(values: &mut [f64]) -> f64 {
    let len = values.len();
    if len == 0 {
        return 0.0;
    }
    let mid = len / 2;
    values.select_nth_unstable_by(mid, f64::total_cmp);
    let upper = values[mid];
    if len.is_multiple_of(2) {
        let lower = values[..mid]
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        (lower + upper) / 2.0
    } else {
        upper
    }
}

fn severity_from_score(score: u32) -> Severity {
    if score >= 75 {
        Severity::Critical
    } else if score >= 50 {
        Severity::High
    } else if score >= 25 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

const HTTP_PORTS: &[u16] = &[80, 8000, 8008, 8080, 8081, 8443, 8888, 9000];
const TLS_PORTS: &[u16] = &[443, 8443, 465, 636, 993, 995, 5223, 9443];
const DNS_PORTS: &[u16] = &[53, 853, 5353];
const FTP_PORTS: &[u16] = &[20, 21, 2121];
const SMTP_PORTS: &[u16] = &[25, 465, 587];
const WELL_KNOWN_SERVER_PORTS: &[u16] = &[
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995,
];
const COMMON_CLIENT_SERVICE_PORTS: &[u16] = &[
    21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 8000, 8008, 8080, 8443, 8888,
];
const INFRA_UDP_PERIODIC_PORTS: &[u16] = &[53, 67, 68, 123, 137, 138, 1900, 5353, 5355];

fn is_http_port(port: u16) -> bool {
    HTTP_PORTS.contains(&port)
}

fn is_tls_port(port: u16) -> bool {
    TLS_PORTS.contains(&port)
}

/// Unified web-service port classification shared by port-mismatch detection,
/// reverse-reply filtering, and Storyline ATT&CK protocol mapping.
fn is_web_service_port(port: u16) -> bool {
    is_http_port(port) || is_tls_port(port)
}

fn is_standard_port(app: &str, port: u16) -> bool {
    if app.eq_ignore_ascii_case("HTTP") {
        is_http_port(port)
    } else if app.eq_ignore_ascii_case("TLS") || app.eq_ignore_ascii_case("HTTPS") {
        is_tls_port(port)
    } else if app.eq_ignore_ascii_case("DNS") {
        DNS_PORTS.contains(&port)
    } else if app.eq_ignore_ascii_case("FTP") {
        FTP_PORTS.contains(&port)
    } else if app.eq_ignore_ascii_case("SMTP") {
        SMTP_PORTS.contains(&port)
    } else {
        true
    }
}

fn is_reversed_server_reply(app: Option<&str>, src_port: u16, dst_port: u16) -> bool {
    if src_port >= 1024 || dst_port < 1024 {
        return false;
    }
    match app {
        Some(a) => is_standard_port(a, src_port),
        None => WELL_KNOWN_SERVER_PORTS.contains(&src_port),
    }
}

fn is_common_client_service_port(port: u16) -> bool {
    COMMON_CLIENT_SERVICE_PORTS.contains(&port)
}

fn is_broadcast_or_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast() || v4.octets()[3] == 255,
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

fn is_infra_periodic_port(proto: TransportProto, dst_port: u16) -> bool {
    match proto {
        TransportProto::Udp => INFRA_UDP_PERIODIC_PORTS.contains(&dst_port),
        TransportProto::Tcp => dst_port == 53,
        _ => false,
    }
}

fn is_suspicious_sni_tld(sni: &str) -> bool {
    [
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".onion",
    ]
    .iter()
    .any(|t| sni.ends_with(t))
}

fn is_high_value_sni(sni: &str) -> bool {
    sni.parse::<IpAddr>().is_ok() || is_suspicious_sni_tld(sni)
}

fn sni_priority(sni: &str, count: usize) -> u64 {
    let count = count.min(u32::MAX as usize) as u64;
    let rarity = (u32::MAX as u64).saturating_sub(count);
    if is_high_value_sni(sni) {
        (1u64 << 63).saturating_add(rarity)
    } else {
        rarity
    }
}

fn parse_icmp_mode_ips(mode: &str) -> Option<(IpAddr, IpAddr)> {
    let inner = mode
        .split_once(" [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(inside, _)| inside)
        .or_else(|| {
            mode.split_once(" (")
                .and_then(|(_, rest)| rest.split_once(')'))
                .map(|(inside, _)| inside)
        })?;
    let (s, d) = inner.split_once("->")?;
    let src = s.trim().trim_start_matches('[').parse::<IpAddr>().ok()?;
    let dst = d.trim().trim_end_matches(']').parse::<IpAddr>().ok()?;
    Some((src, dst))
}

fn md_escape_cell(s: &str) -> String {
    let single_line = s.replace(['\r', '\n'], " ");
    let sanitized = crate::model::sanitize_terminal_inline(&single_line);
    let mut out = String::with_capacity(sanitized.len() + 8);
    for ch in sanitized.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn ts_ms_for_packet(index: &CaptureIndex, pkt_idx: u32) -> Option<i64> {
    let idx = pkt_idx as usize;
    let rec = index.packets.get(idx)?;
    if !index.packet_has_timestamp(idx) || rec.ts_rel_us == i64::MIN {
        return None;
    }
    Some(rec.ts_rel_us / 1000)
}

fn host_only(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    if host.matches(':').count() == 1
        && let Some((h, _)) = host.rsplit_once(':')
    {
        return h;
    }
    host
}

// ---------------------------------------------------------------------------
// Core intel analyzer
// ---------------------------------------------------------------------------

const EP_ALERT_WEIGHT: u64 = 1 << 40;
const EP_STREAM_WEIGHT: u64 = 1024;
const EP_LONG_CONN_WEIGHT: u64 = 4096;
const EP_HTTP_WEIGHT: u64 = 16;
const EP_HTTP_ERR_WEIGHT: u64 = 64;

#[derive(Default)]
struct EpAcc {
    bytes_sent: u64,
    bytes_recv: u64,
    stream_count: usize,
    peers: HashSet<IpAddr>,
    dst_ports: HashSet<u16>,
    http_total: usize,
    http_4xx: usize,
    http_5xx: usize,
    long_conn_count: usize,
    alerts: AlertBreakdown,
    reasons: Vec<String>,
    sample_stream_id: Option<u32>,
    first_frame: Option<u32>,
    max_alert_sev: u8, // 0=none, 1=med, 2=high, 3=crit
    tracker_seq: u64,
}

fn endpoint_value(acc: &EpAcc) -> u64 {
    let alerts = acc.alerts.total() as u64;
    let bytes = acc.bytes_sent.saturating_add(acc.bytes_recv);
    alerts
        .saturating_mul(EP_ALERT_WEIGHT)
        .saturating_add(bytes)
        .saturating_add((acc.stream_count as u64).saturating_mul(EP_STREAM_WEIGHT))
        .saturating_add((acc.long_conn_count as u64).saturating_mul(EP_LONG_CONN_WEIGHT))
        .saturating_add((acc.http_total as u64).saturating_mul(EP_HTTP_WEIGHT))
        .saturating_add(((acc.http_4xx + acc.http_5xx) as u64).saturating_mul(EP_HTTP_ERR_WEIGHT))
}

/// Bounded endpoint accumulator with priority eviction: low-value noise
/// endpoints are replaced by high-value targets (e.g. alert-bearing hosts)
/// instead of permanently occupying the cap (FW-18).
struct EndpointTracker {
    map: HashMap<IpAddr, EpAcc>,
    cap: usize,
    heap: BinaryHeap<Reverse<(u64, u64, IpAddr)>>,
    next_seq: u64,
}

impl EndpointTracker {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            cap,
            heap: BinaryHeap::new(),
            next_seq: 0,
        }
    }

    fn push_snapshot(&mut self, ip: IpAddr, value: u64, seq: u64) {
        self.heap.push(Reverse((value, seq, ip)));
    }

    fn peek_min_current(&mut self) -> Option<(u64, IpAddr)> {
        loop {
            let Reverse((value, seq, ip)) = *self.heap.peek()?;
            let Some(acc) = self.map.get(&ip) else {
                let _ = self.heap.pop();
                continue;
            };
            if acc.tracker_seq != seq {
                let _ = self.heap.pop();
                continue;
            }
            let current = endpoint_value(acc);
            if current != value {
                let _ = self.heap.pop();
                self.push_snapshot(ip, current, seq);
                continue;
            }
            return Some((current, ip));
        }
    }

    fn entry(&mut self, ip: IpAddr, weight: u64, truncated: &mut bool) -> Option<&mut EpAcc> {
        if self.map.contains_key(&ip) {
            return self.map.get_mut(&ip);
        }
        if self.cap == 0 {
            *truncated = true;
            return None;
        }
        if self.map.len() >= self.cap {
            *truncated = true;
            let (min_value, min_ip) = self.peek_min_current()?;
            if weight <= min_value {
                return None;
            }
            let _ = self.map.remove(&min_ip);
            if matches!(self.heap.peek(), Some(Reverse((_, _, top_ip))) if *top_ip == min_ip) {
                let _ = self.heap.pop();
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let acc = EpAcc {
            tracker_seq: seq,
            ..Default::default()
        };
        self.map.insert(ip, acc);
        self.push_snapshot(ip, 0, seq);
        self.map.get_mut(&ip)
    }

    fn into_map(self) -> HashMap<IpAddr, EpAcc> {
        self.map
    }
}

fn insert_tracker_item<T: Eq + std::hash::Hash>(
    set: &mut HashSet<T>,
    value: T,
    cap: usize,
    truncated: &mut bool,
) {
    if set.len() < cap {
        set.insert(value);
    } else if !set.contains(&value) {
        *truncated = true;
    }
}

type VScanEntry = (HashSet<u16>, usize, usize, u32, u32);
type HScanEntry = (HashSet<IpAddr>, usize, usize, u32, u32);
type BeaconSample = (i64, u64, u32, u32);
type SniEntry = (usize, IpAddr, IpAddr, u16, u32, u32);

fn transport_proto_rank(proto: TransportProto) -> (u8, u8) {
    match proto {
        TransportProto::Tcp => (0, 0),
        TransportProto::Udp => (1, 0),
        TransportProto::Icmp => (2, 0),
        TransportProto::Other(v) => (3, v),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BeaconKey {
    src: IpAddr,
    dst: IpAddr,
    dst_port: u16,
    proto: TransportProto,
}

impl BeaconKey {
    fn new(src: IpAddr, dst: IpAddr, dst_port: u16, proto: TransportProto) -> Self {
        Self {
            src,
            dst,
            dst_port,
            proto,
        }
    }
}

impl Ord for BeaconKey {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.src
            .cmp(&other.src)
            .then_with(|| self.dst.cmp(&other.dst))
            .then_with(|| self.dst_port.cmp(&other.dst_port))
            .then_with(|| transport_proto_rank(self.proto).cmp(&transport_proto_rank(other.proto)))
    }
}

impl PartialOrd for BeaconKey {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

struct BeaconGroup {
    samples: Vec<BeaconSample>,
    protected: bool,
}

fn beacon_group_score(_: &BeaconKey, group: &BeaconGroup) -> u64 {
    if group.protected {
        u64::MAX
    } else {
        group.samples.len() as u64
    }
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_intel(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    tunnel_findings: &[TunnelFinding],
    sql_blinds: &[SqlBlindResult],
    dns_coverts: &[DnsCovertChannel],
    icmp_coverts: &[IcmpCovertResult],
) -> IntelReport {
    analyze_intel_cancellable(
        index,
        txns,
        web_findings,
        webshell_findings,
        tunnel_findings,
        sql_blinds,
        dns_coverts,
        icmp_coverts,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_intel_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    tunnel_findings: &[TunnelFinding],
    sql_blinds: &[SqlBlindResult],
    dns_coverts: &[DnsCovertChannel],
    icmp_coverts: &[IcmpCovertResult],
    cancel: Option<&AtomicBool>,
) -> IntelReport {
    analyze_intel_with_limits(
        index,
        txns,
        web_findings,
        webshell_findings,
        tunnel_findings,
        sql_blinds,
        dns_coverts,
        icmp_coverts,
        cancel,
        &IntelLimits::DEFAULT,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_intel_with_limits(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    tunnel_findings: &[TunnelFinding],
    sql_blinds: &[SqlBlindResult],
    dns_coverts: &[DnsCovertChannel],
    icmp_coverts: &[IcmpCovertResult],
    cancel: Option<&AtomicBool>,
    limits: &IntelLimits,
) -> IntelReport {
    let mut report = IntelReport::default();
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return report;
    }

    // 1. Stream-level aggregation for endpoints, scans, long conns, port mismatches, beacons.
    let mut eps = EndpointTracker::new(limits.max_intel_endpoints);
    let mut stream_lookup = StreamLookup::new(index);
    // Vertical scan: (src, dst) -> (distinct dst_ports, total flows, small/unanswered flows, sample stream, first frame)
    let vscan_score = |_: &(IpAddr, IpAddr), entry: &VScanEntry| -> u64 {
        (entry.0.len() as u64)
            .saturating_mul(1_000_000)
            .saturating_add((entry.1 as u64).saturating_mul(1000))
            .saturating_add(entry.2 as u64)
    };
    let mut vscan: EvictingMap<(IpAddr, IpAddr), VScanEntry, _> =
        EvictingMap::new(limits.max_scan_trackers, vscan_score);
    // Horizontal scan: (src, dst_port) -> (distinct dsts, total flows, small/unanswered flows, sample stream, first frame)
    let hscan_score = |_: &(IpAddr, u16), entry: &HScanEntry| -> u64 {
        (entry.0.len() as u64)
            .saturating_mul(1_000_000)
            .saturating_add((entry.1 as u64).saturating_mul(1000))
            .saturating_add(entry.2 as u64)
    };
    let mut hscan: EvictingMap<(IpAddr, u16), HScanEntry, _> =
        EvictingMap::new(limits.max_scan_trackers, hscan_score);
    let mut beacon_scratch = BeaconScratch::default();
    // Beacon grouping by stream start timestamps: (src, dst, dst_port, proto) -> samples
    let mut beacon_streams: EvictingMap<BeaconKey, BeaconGroup, _> =
        EvictingMap::new(limits.max_beacon_stream_keys, beacon_group_score);
    let sni_score = |sni: &String, entry: &SniEntry| -> u64 { sni_priority(sni, entry.0) };
    // SNI tracking
    let mut sni_counts: EvictingMap<String, SniEntry, _> =
        EvictingMap::new(limits.max_tracked_snis, sni_score);

    // Pre-pass counting filter for stream-level beacon candidates (M12-01):
    // skips 1..3-sample noise flows without allocating HashMap entries.
    let mut stream_beacon_filter = BeaconKeyFilter::new(limits.beacon_filter_len);
    for (ord, st) in index.streams.iter().enumerate() {
        if ord & 2047 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if is_broadcast_or_multicast(st.dst_ip) {
            continue;
        }
        if ts_ms_for_packet(index, st.first_pkt).is_some()
            && ts_ms_for_packet(index, st.last_pkt).is_some()
        {
            let bkey = BeaconKey::new(st.src_ip, st.dst_ip, st.dst_port, st.proto);
            stream_beacon_filter.record(&bkey);
        }
    }

    // Bounded Top-K collectors keep heap usage capped at MAX_* regardless of capture size (M11-02).
    let mut top_long_conns = BoundedTopK::new(MAX_LONG_CONNS, |a: &LongConnFinding, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.stream_id.cmp(&b.stream_id))
    });
    let mut top_port_mismatches =
        BoundedTopK::new(MAX_PORT_MISMATCHES, |a: &PortMismatchFinding, b| {
            a.stream_id.cmp(&b.stream_id)
        });
    let mut top_rare_snis = BoundedTopK::new(MAX_RARE_SNIS, |a: &RareSniFinding, b| {
        a.count.cmp(&b.count).then_with(|| a.sni.cmp(&b.sni))
    });
    let mut top_scans = BoundedTopK::new(MAX_SCAN_FINDINGS, |a: &ScanFinding, b| {
        b.distinct_count
            .cmp(&a.distinct_count)
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.target.cmp(&b.target))
    });
    let mut top_beacons = BoundedTopK::new(MAX_BEACON_CANDIDATES, |a: &BeaconCandidate, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.sample_count.cmp(&a.sample_count))
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.dst_ip.cmp(&b.dst_ip))
            .then_with(|| a.dst_port.cmp(&b.dst_port))
            .then_with(|| a.proto.cmp(&b.proto))
    });

    for (ord, st) in index.streams.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        // Stream endpoint resolution now uses O(1) on-demand lookup instead of a
        // capped map, so every stream participates in correlation. Keep the
        // injected-limit truncation flag for tests that override the cap.
        if limits.max_intel_endpoints < MAX_INTEL_ENDPOINTS && ord >= limits.max_intel_endpoints {
            report.stream_tracker_truncated = true;
        }

        let total_stream_bytes = st.bytes_a2b.saturating_add(st.bytes_b2a);
        let stream_weight = total_stream_bytes.saturating_add(EP_STREAM_WEIGHT);
        if let Some(src_acc) = eps.entry(
            st.src_ip,
            stream_weight,
            &mut report.endpoint_accumulator_truncated,
        ) {
            src_acc.bytes_sent = src_acc.bytes_sent.saturating_add(st.bytes_a2b);
            src_acc.bytes_recv = src_acc.bytes_recv.saturating_add(st.bytes_b2a);
            src_acc.stream_count += 1;
            insert_tracker_item(
                &mut src_acc.peers,
                st.dst_ip,
                limits.max_tracker_items,
                &mut report.tracker_items_truncated,
            );
            insert_tracker_item(
                &mut src_acc.dst_ports,
                st.dst_port,
                limits.max_tracker_items,
                &mut report.tracker_items_truncated,
            );
            if src_acc.sample_stream_id.is_none() {
                src_acc.sample_stream_id = Some(st.id);
                src_acc.first_frame = Some(st.first_pkt.saturating_add(1));
            }
        }

        if let Some(dst_acc) = eps.entry(
            st.dst_ip,
            stream_weight,
            &mut report.endpoint_accumulator_truncated,
        ) {
            dst_acc.bytes_sent = dst_acc.bytes_sent.saturating_add(st.bytes_b2a);
            dst_acc.bytes_recv = dst_acc.bytes_recv.saturating_add(st.bytes_a2b);
            dst_acc.stream_count += 1;
            insert_tracker_item(
                &mut dst_acc.peers,
                st.src_ip,
                limits.max_tracker_items,
                &mut report.tracker_items_truncated,
            );
            if dst_acc.sample_stream_id.is_none() {
                dst_acc.sample_stream_id = Some(st.id);
                dst_acc.first_frame = Some(st.first_pkt.saturating_add(1));
            }
        }

        let is_small_or_unanswered = st.bytes_b2a == 0 || total_stream_bytes <= 256;
        // Exclude any established bidirectional bulk flow (including passive FTP data streams
        // whose `app_proto` is `None` in the core reader) and well-known reversed server replies (M11-01).
        let is_established_bulk_data = total_stream_bytes > 1024 && st.bytes_b2a > 0;
        let is_reversed_reply =
            is_reversed_server_reply(st.app_proto.as_deref(), st.src_port, st.dst_port);
        if !is_established_bulk_data && !is_reversed_reply {
            let vkey = (st.src_ip, st.dst_ip);
            let mut refresh_vscan = false;
            if let Some((vs, inserted)) = vscan.get_or_insert(
                vkey,
                || {
                    let mut ports = HashSet::new();
                    ports.insert(st.dst_port);
                    (
                        ports,
                        1,
                        if is_small_or_unanswered { 1 } else { 0 },
                        st.id,
                        st.first_pkt.saturating_add(1),
                    )
                },
                &mut report.scan_accumulator_truncated,
            ) && !inserted
            {
                insert_tracker_item(
                    &mut vs.0,
                    st.dst_port,
                    limits.max_tracker_items,
                    &mut report.tracker_items_truncated,
                );
                vs.1 += 1;
                if is_small_or_unanswered {
                    vs.2 += 1;
                }
                refresh_vscan = true;
            }
            if refresh_vscan {
                vscan.refresh(&vkey);
            }
        }

        let hkey = (st.src_ip, st.dst_port);
        let mut refresh_hscan = false;
        if let Some((hs, inserted)) = hscan.get_or_insert(
            hkey,
            || {
                let mut dsts = HashSet::new();
                dsts.insert(st.dst_ip);
                (
                    dsts,
                    1,
                    if is_small_or_unanswered { 1 } else { 0 },
                    st.id,
                    st.first_pkt.saturating_add(1),
                )
            },
            &mut report.scan_accumulator_truncated,
        ) && !inserted
        {
            insert_tracker_item(
                &mut hs.0,
                st.dst_ip,
                limits.max_tracker_items,
                &mut report.tracker_items_truncated,
            );
            hs.1 += 1;
            if is_small_or_unanswered {
                hs.2 += 1;
            }
            refresh_hscan = true;
        }
        if refresh_hscan {
            hscan.refresh(&hkey);
        }

        // Long connection detection
        let t0 = ts_ms_for_packet(index, st.first_pkt);
        let t1 = ts_ms_for_packet(index, st.last_pkt);
        if let (Some(a), Some(b)) = (t0, t1) {
            let dur = b.saturating_sub(a).max(0) as u64;
            if dur >= LONG_CONN_THRESHOLD_MS {
                if let Some(acc) = eps.entry(
                    st.src_ip,
                    EP_LONG_CONN_WEIGHT,
                    &mut report.endpoint_accumulator_truncated,
                ) {
                    acc.long_conn_count += 1;
                }
                top_long_conns.push(LongConnFinding {
                    stream_id: st.id,
                    endpoint: format!(
                        "{}:{} <-> {}:{}",
                        st.src_ip, st.src_port, st.dst_ip, st.dst_port
                    ),
                    proto: format!("{:?}", st.proto),
                    duration_ms: dur,
                    total_bytes: total_stream_bytes,
                    packet_count: st.packet_count,
                    first_frame: st.first_pkt.saturating_add(1),
                });
            }
            if !is_broadcast_or_multicast(st.dst_ip) {
                let bkey = BeaconKey::new(st.src_ip, st.dst_ip, st.dst_port, st.proto);
                if stream_beacon_filter.maybe_at_least(&bkey, limits.beacon_stream_min_samples) {
                    let frame = st.first_pkt.saturating_add(1);
                    let mut refresh_beacon = false;
                    let mut sample_truncated = false;
                    {
                        let inserted_group = beacon_streams.get_or_insert_evicting(
                            bkey,
                            || BeaconGroup {
                                samples: vec![(a, total_stream_bytes, st.id, frame)],
                                protected: false,
                            },
                            &mut report.beacon_keys_truncated,
                            |key, group| {
                                group.samples.sort_by_key(|s| s.0);
                                if compute_beacon_metrics(*key, &group.samples, &mut beacon_scratch)
                                    .is_some()
                                {
                                    group.protected = true;
                                    false
                                } else {
                                    true
                                }
                            },
                        );
                        if let Some((group, inserted)) = inserted_group
                            && !inserted
                        {
                            if group.samples.len() < limits.max_beacon_samples_per_key {
                                group.samples.push((a, total_stream_bytes, st.id, frame));
                                refresh_beacon = true;
                            } else {
                                sample_truncated = true;
                            }
                        }
                    }
                    if refresh_beacon {
                        beacon_streams.refresh(&bkey);
                    }
                    if sample_truncated {
                        report.beacon_samples_truncated = true;
                    }
                }
            }
        }

        // Non-standard port protocol mismatch (check server destination port primarily,
        // while ignoring reversed replies from a well-known server port < 1024 to an ephemeral port).
        if let Some(ref app) = st.app_proto
            && !is_standard_port(app, st.dst_port)
            && !is_reversed_reply
        {
            if let Some(acc) = eps.entry(
                st.src_ip,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc.alerts.port_mismatch += 1;
            }
            top_port_mismatches.push(PortMismatchFinding {
                stream_id: st.id,
                endpoint: format!(
                    "{}:{} -> {}:{}",
                    st.src_ip, st.src_port, st.dst_ip, st.dst_port
                ),
                detected_proto: app.clone(),
                dst_port: st.dst_port,
                first_frame: st.first_pkt.saturating_add(1),
                reason: format!("{app} 运行在非标端口 {}", st.dst_port),
            });
        }
    }

    let (lc_items, lc_total, lc_trunc) = top_long_conns.finish();
    report.long_conns = lc_items;
    report.total_long_conns = lc_total;
    report.long_conns_truncated = lc_trunc;

    let (pm_items, pm_total, pm_trunc) = top_port_mismatches.finish();
    report.port_mismatches = pm_items;
    report.total_port_mismatches = pm_total;
    report.port_mismatches_truncated = pm_trunc;

    // Rare SNI extraction from sparse packet metadata (packet-order deterministic)
    let mut sni_packets: Vec<u32> = index.meta.keys().copied().collect();
    sni_packets.sort_unstable();
    let mut sni_low = String::new();
    for (ord, pkt_idx) in sni_packets.into_iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let Some(meta) = index.meta.get(&pkt_idx) else {
            continue;
        };
        if let Some(ref sni) = meta.tls_sni {
            sni_low.clear();
            sni_low.push_str(sni.trim());
            sni_low.make_ascii_lowercase();
            if sni_low.is_empty() {
                continue;
            }
            let rec = match index.packets.get(pkt_idx as usize) {
                Some(r) => r,
                None => continue,
            };
            let Some(st) = stream_lookup.get(rec.stream_id) else {
                continue;
            };
            let (src, dst, dport) = (st.src_ip, st.dst_ip, st.dst_port);
            let mut refresh_sni = false;
            if let Some(e) = sni_counts.get_mut(&sni_low) {
                e.0 += 1;
                refresh_sni = true;
            } else {
                let _ = sni_counts.get_or_insert(
                    sni_low.clone(),
                    || (1, src, dst, dport, rec.stream_id, pkt_idx.saturating_add(1)),
                    &mut report.sni_truncated,
                );
            }
            if refresh_sni {
                sni_counts.refresh(&sni_low);
            }
        }
    }
    let distinct_snis = sni_counts.len();
    for (ord, (sni, (cnt, src, dst, dport, sid, frame))) in sni_counts.into_pairs().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let is_ip_sni = sni.parse::<IpAddr>().is_ok();
        let is_susp_tld = is_suspicious_sni_tld(&sni);
        let is_rare = distinct_snis >= 10 && cnt == 1;
        if is_ip_sni || is_susp_tld || is_rare {
            let reason = if is_ip_sni {
                "SNI 直接使用 IP 地址".to_string()
            } else if is_susp_tld {
                "SNI 命中高危/冷门顶级域".to_string()
            } else {
                format!("全抓包稀有 SNI（仅出现 {cnt} 次）")
            };
            top_rare_snis.push(RareSniFinding {
                sni,
                count: cnt,
                src_ip: src.to_string(),
                dst_ip: dst.to_string(),
                dst_port: dport,
                stream_id: sid,
                frame_number: frame,
                reason,
            });
        }
    }
    let (sni_items, sni_total, sni_trunc) = top_rare_snis.finish();
    report.rare_snis = sni_items;
    report.total_rare_snis = sni_total;
    report.rare_snis_truncated = sni_trunc;

    // 2. Port & host scan detection (count all alerts deterministically with bounded Top-K details)
    for (ord, ((src, dst), (ports, total_flows, small_flows, sid, frame))) in
        vscan.into_pairs().enumerate()
    {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let small_ratio = if total_flows > 0 {
            small_flows as f32 / total_flows as f32
        } else {
            0.0
        };
        if ports.len() >= 15 && small_ratio >= 0.5 {
            let sev = if ports.len() >= 50 {
                Severity::High
            } else {
                Severity::Medium
            };
            if let Some(acc) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc.alerts.scan += 1;
            }
            top_scans.push(ScanFinding {
                src_ip: src.to_string(),
                kind: "垂直端口扫描".to_string(),
                target: dst.to_string(),
                distinct_count: ports.len(),
                sample_stream_id: sid,
                first_frame: frame,
                severity: sev,
            });
        }
    }
    for (ord, ((src, port), (dsts, total_flows, small_flows, sid, frame))) in
        hscan.into_pairs().enumerate()
    {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let small_ratio = if total_flows > 0 {
            small_flows as f32 / total_flows as f32
        } else {
            0.0
        };
        let is_scan = if is_common_client_service_port(port) {
            // Avoid flagging normal web/DNS browsing to >=10 distinct hosts;
            // require broad fanout AND predominantly small/unanswered probes.
            dsts.len() >= 20 && small_ratio >= 0.7
        } else {
            dsts.len() >= 10 && small_ratio >= 0.3
        };
        if is_scan {
            let sev = if dsts.len() >= 30 {
                Severity::High
            } else {
                Severity::Medium
            };
            if let Some(acc) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc.alerts.scan += 1;
            }
            top_scans.push(ScanFinding {
                src_ip: src.to_string(),
                kind: "水平主机扫描".to_string(),
                target: format!("*:{port}"),
                distinct_count: dsts.len(),
                sample_stream_id: sid,
                first_frame: frame,
                severity: sev,
            });
        }
    }
    let (sc_items, sc_total, sc_trunc) = top_scans.finish();
    report.scans = sc_items;
    report.total_scans = sc_total;
    report.scans_truncated = sc_trunc;

    // 3. Improved RITA Beacon / Heartbeat detection (stream-level first, packet-level fallback for single/few long TCP/UDP flows)
    let mut beacon_pairs_seen: HashSet<BeaconKey> = HashSet::new();
    for (ord, (key, group)) in beacon_streams.into_pairs().enumerate() {
        if ord & 255 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let mut samples = group.samples;
        if is_broadcast_or_multicast(key.dst)
            || samples.len() < limits.beacon_stream_min_samples as usize
        {
            continue;
        }
        samples.sort_by_key(|s| s.0);
        if let Some(bc) = evaluate_beacon_samples(key, &samples, "stream", &mut beacon_scratch) {
            beacon_pairs_seen.insert(key);
            if bc.severity != Severity::Low
                && let Some(acc) = eps.entry(
                    key.src,
                    EP_ALERT_WEIGHT,
                    &mut report.endpoint_accumulator_truncated,
                )
            {
                acc.alerts.beacon += 1;
            }
            top_beacons.push(bc);
        }
    }
    // Packet-level fallback for long-lived single/few TCP/UDP streams (e.g. keep-alive HTTP C2 or UDP beacon).
    // Note: ICMP without stream_id is analyzed separately by `analyze_icmp_covert`.
    if index.packets.len() <= limits.max_packet_fallback_packets {
        let mut pkt_beacon_filter = BeaconKeyFilter::new(limits.beacon_filter_len);
        for (pkt_idx, rec) in index.packets.iter().enumerate() {
            if pkt_idx & 4095 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return report;
            }
            if rec.stream_id == crate::model::NO_STREAM
                || !index.packet_has_timestamp(pkt_idx)
                || rec.ts_rel_us == i64::MIN
                || index.packet_is_b2a_fast(pkt_idx)
            {
                continue;
            }
            if let Some(flags) = index.packet_tcp_flags_fast(pkt_idx) {
                let is_syn_rst_fin = (flags & 0x07) != 0;
                let is_pure_ack_no_payload = (flags == 0x10) && rec.origlen <= 74;
                if is_syn_rst_fin || is_pure_ack_no_payload {
                    continue;
                }
            }
            let Some(st) = stream_lookup.get(rec.stream_id) else {
                continue;
            };
            if is_broadcast_or_multicast(st.dst_ip) {
                continue;
            }
            let key = BeaconKey::new(st.src_ip, st.dst_ip, st.dst_port, st.proto);
            if !beacon_pairs_seen.contains(&key) {
                pkt_beacon_filter.record(&key);
            }
        }

        let mut pkt_flows: EvictingMap<BeaconKey, BeaconGroup, _> =
            EvictingMap::new(limits.max_beacon_stream_keys, beacon_group_score);
        for (pkt_idx, rec) in index.packets.iter().enumerate() {
            if pkt_idx & 4095 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return report;
            }
            if rec.stream_id == crate::model::NO_STREAM
                || !index.packet_has_timestamp(pkt_idx)
                || rec.ts_rel_us == i64::MIN
            {
                continue;
            }
            // Use the packed `dir_b2a` bitset (not sparse `meta.is_b2a`) for direction filtering.
            if index.packet_is_b2a_fast(pkt_idx) {
                continue;
            }
            // Skip TCP handshake/teardown and tiny pure-ACK packets lacking payload.
            if let Some(flags) = index.packet_tcp_flags_fast(pkt_idx) {
                let is_syn_rst_fin = (flags & 0x07) != 0;
                let is_pure_ack_no_payload = (flags == 0x10) && rec.origlen <= 74;
                if is_syn_rst_fin || is_pure_ack_no_payload {
                    continue;
                }
            }
            let Some(st) = stream_lookup.get(rec.stream_id) else {
                continue;
            };
            if is_broadcast_or_multicast(st.dst_ip) {
                continue;
            }
            let key = BeaconKey::new(st.src_ip, st.dst_ip, st.dst_port, st.proto);
            if beacon_pairs_seen.contains(&key)
                || !pkt_beacon_filter.maybe_at_least(&key, limits.beacon_packet_min_samples)
            {
                continue;
            }
            let sample = (
                rec.ts_rel_us / 1000,
                rec.origlen as u64,
                st.id,
                (pkt_idx as u32).saturating_add(1),
            );
            let mut refresh_pkt = false;
            let mut sample_truncated = false;
            {
                let inserted_flow = pkt_flows.get_or_insert_evicting(
                    key,
                    || BeaconGroup {
                        samples: vec![sample],
                        protected: false,
                    },
                    &mut report.beacon_keys_truncated,
                    |victim_key, group| {
                        beacon_group_should_evict(victim_key, group, &mut beacon_scratch)
                    },
                );
                if let Some((group, inserted)) = inserted_flow
                    && !inserted
                {
                    if group.samples.len() < limits.max_beacon_samples_per_key {
                        group.samples.push(sample);
                        refresh_pkt = true;
                    } else {
                        sample_truncated = true;
                    }
                }
            }
            if refresh_pkt {
                pkt_flows.refresh(&key);
            }
            if sample_truncated {
                report.beacon_samples_truncated = true;
            }
        }
        for (ord, (key, group)) in pkt_flows.into_pairs().enumerate() {
            if ord & 255 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return report;
            }
            let mut samples = group.samples;
            if samples.len() < limits.beacon_packet_min_samples as usize {
                continue;
            }
            samples.sort_by_key(|s| s.0);
            if let Some(bc) = evaluate_beacon_samples(key, &samples, "packet", &mut beacon_scratch)
            {
                if bc.severity != Severity::Low
                    && let Some(acc) = eps.entry(
                        key.src,
                        EP_ALERT_WEIGHT,
                        &mut report.endpoint_accumulator_truncated,
                    )
                {
                    acc.alerts.beacon += 1;
                }
                top_beacons.push(bc);
            }
        }
    } else {
        report.packet_fallback_skipped = true;
    }
    let (bc_items, bc_total, bc_trunc) = top_beacons.finish();
    report.beacons = bc_items;
    report.total_beacons = bc_total;
    report.beacons_truncated = bc_trunc;

    // 4. HTTP status & alert stacking
    for (ord, txn) in txns.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if let Some(src) = stream_lookup.get(txn.stream_id).map(|st| st.src_ip)
            && let Some(acc) = eps.entry(
                src,
                EP_HTTP_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            )
        {
            acc.http_total += 1;
            if let Some(code) = txn.status {
                if (400..500).contains(&code) {
                    acc.http_4xx += 1;
                } else if code >= 500 {
                    acc.http_5xx += 1;
                }
            }
        }
    }

    let bump_sev = |cur: &mut u8, sev: Severity| {
        let v = match sev {
            Severity::Critical => 3,
            Severity::High => 2,
            Severity::Medium => 1,
            Severity::Low => 0,
        };
        if v > *cur {
            *cur = v;
        }
    };

    for (ord, wf) in web_findings.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if let Some(src) = stream_lookup.get(wf.stream_id).map(|st| st.src_ip)
            && let Some(acc) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            )
        {
            acc.alerts.web += 1;
            bump_sev(&mut acc.max_alert_sev, wf.severity);
        }
    }
    for (ord, ws) in webshell_findings.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if let Some((src, dst)) = stream_lookup
            .get(ws.stream_id)
            .map(|st| (st.src_ip, st.dst_ip))
        {
            let sev = match ws.confidence {
                WebshellConfidence::Confirmed => Severity::Critical,
                WebshellConfidence::High => Severity::High,
                WebshellConfidence::Medium => Severity::Medium,
            };
            if let Some(acc_s) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc_s.alerts.webshell += 1;
                bump_sev(&mut acc_s.max_alert_sev, sev);
            }
            if let Some(acc_d) = eps.entry(
                dst,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc_d.alerts.webshell += 1;
                bump_sev(&mut acc_d.max_alert_sev, sev);
            }
        }
    }
    for (ord, tn) in tunnel_findings.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if let Some((src, dst)) = stream_lookup
            .get(tn.stream_id)
            .map(|st| (st.src_ip, st.dst_ip))
        {
            let sev = match tn.confidence {
                WebshellConfidence::Confirmed => Severity::Critical,
                WebshellConfidence::High => Severity::High,
                WebshellConfidence::Medium => Severity::Medium,
            };
            if let Some(acc_s) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc_s.alerts.tunnel += 1;
                bump_sev(&mut acc_s.max_alert_sev, sev);
            }
            if let Some(acc_d) = eps.entry(
                dst,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc_d.alerts.tunnel += 1;
                bump_sev(&mut acc_d.max_alert_sev, sev);
            }
        }
    }
    for (ord, sb) in sql_blinds.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let mut credited = false;
        let resolved_sid = sb.stream_id.or_else(|| {
            sb.first_frame
                .or_else(|| sb.positions.first().and_then(|c| c.frame_number))
                .and_then(|f| f.checked_sub(1))
                .and_then(|idx| index.packets.get(idx as usize))
                .map(|rec| rec.stream_id)
                .filter(|&sid| sid != crate::model::NO_STREAM)
        });
        if let Some(sid) = resolved_sid
            && let Some((src, dst)) = stream_lookup.get(sid).map(|st| (st.src_ip, st.dst_ip))
        {
            if let Some(acc_s) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            ) {
                acc_s.alerts.sqli_blind += 1;
                bump_sev(&mut acc_s.max_alert_sev, Severity::High);
            }
            if dst != src
                && let Some(acc_d) = eps.entry(
                    dst,
                    EP_ALERT_WEIGHT,
                    &mut report.endpoint_accumulator_truncated,
                )
            {
                acc_d.alerts.sqli_blind += 1;
                bump_sev(&mut acc_d.max_alert_sev, Severity::High);
            }
            credited = true;
        }
        if !credited
            && let Ok(ip) = host_only(&sb.host).parse::<IpAddr>()
            && let Some(acc) = eps.entry(
                ip,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            )
        {
            acc.alerts.sqli_blind += 1;
            bump_sev(&mut acc.max_alert_sev, Severity::High);
        }
    }
    for (ord, dc) in dns_coverts.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if let Some(frame_1b) = dc.first_frame
            && let Some(pkt_idx) = frame_1b.checked_sub(1)
            && let Some(rec) = index.packets.get(pkt_idx as usize)
            && let Some(src) = stream_lookup.get(rec.stream_id).map(|st| st.src_ip)
            && let Some(acc) = eps.entry(
                src,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            )
        {
            acc.alerts.dns_covert += 1;
            bump_sev(&mut acc.max_alert_sev, Severity::High);
        }
    }
    for (ord, ic) in icmp_coverts.iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        if ic.packet_count == 0 {
            continue;
        }
        let src_ip = ic
            .src_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .or_else(|| parse_icmp_mode_ips(&ic.mode).map(|(s, _)| s));
        if let Some(src_ip) = src_ip
            && let Some(acc) = eps.entry(
                src_ip,
                EP_ALERT_WEIGHT,
                &mut report.endpoint_accumulator_truncated,
            )
        {
            acc.alerts.icmp_covert += 1;
            bump_sev(&mut acc.max_alert_sev, Severity::High);
        }
    }

    // 5. Compute composite risk score (0..=100) per endpoint with bounded Top-K (M12-03)
    struct EndpointCandidate {
        risk_score: u32,
        alert_total: usize,
        total_bytes: u64,
        ip: IpAddr,
        ratio: f32,
        err_rate: f32,
        acc: EpAcc,
    }
    let mut top_endpoints = BoundedTopK::new(
        MAX_ENDPOINT_ROWS,
        |a: &EndpointCandidate, b: &EndpointCandidate| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.alert_total.cmp(&a.alert_total))
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| a.ip.cmp(&b.ip))
        },
    );
    for (ord, (ip, acc)) in eps.into_map().into_iter().enumerate() {
        if ord & 1023 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return report;
        }
        let ratio = if acc.bytes_recv > 0 {
            (acc.bytes_sent as f64 / acc.bytes_recv as f64).min(999.0) as f32
        } else if acc.bytes_sent > 0 {
            999.0
        } else {
            0.0
        };
        let err_rate = if acc.http_total > 0 {
            (acc.http_4xx + acc.http_5xx) as f32 / acc.http_total as f32
        } else {
            0.0
        };

        let mut score = 0u32;
        if acc.alerts.webshell > 0 {
            score += 45 + (acc.alerts.webshell.min(5) as u32) * 3;
        }
        if acc.alerts.tunnel > 0 {
            score += 35 + (acc.alerts.tunnel.min(5) as u32) * 2;
        }
        if acc.alerts.sqli_blind > 0 {
            score += 28;
        }
        if acc.alerts.dns_covert > 0 || acc.alerts.icmp_covert > 0 {
            score += 28;
        }
        if acc.alerts.web > 0 {
            score += 12 + (acc.alerts.web.min(10) as u32) * 2;
        }
        if acc.alerts.beacon > 0 {
            score += 22;
        }
        if acc.alerts.scan > 0 {
            score += 18;
        }
        if acc.alerts.port_mismatch > 0 {
            score += 10;
        }
        if acc.http_total >= 5 && err_rate >= 0.4 {
            score += 10;
        }
        if acc.bytes_sent >= 100_000 && ratio >= 5.0 {
            score += 10;
        }
        if acc.long_conn_count > 0 {
            score += 6;
        }
        let risk_score = score.min(100);
        let alert_total = acc.alerts.total();
        let total_bytes = acc.bytes_sent.saturating_add(acc.bytes_recv);
        top_endpoints.push(EndpointCandidate {
            risk_score,
            alert_total,
            total_bytes,
            ip,
            ratio,
            err_rate,
            acc,
        });
    }
    let (ep_items, ep_total, ep_trunc) = top_endpoints.finish();
    let rows: Vec<EndpointRisk> = ep_items
        .into_iter()
        .map(|cand| {
            let mut acc = cand.acc;
            if acc.alerts.webshell > 0 {
                acc.reasons
                    .push(format!("Webshell 告警 {} 条", acc.alerts.webshell));
            }
            if acc.alerts.tunnel > 0 {
                acc.reasons
                    .push(format!("代理隧道告警 {} 条", acc.alerts.tunnel));
            }
            if acc.alerts.sqli_blind > 0 {
                acc.reasons
                    .push(format!("SQL 盲注 {} 组", acc.alerts.sqli_blind));
            }
            if acc.alerts.dns_covert > 0 || acc.alerts.icmp_covert > 0 {
                acc.reasons.push(format!(
                    "隐蔽信道 DNS={} ICMP={}",
                    acc.alerts.dns_covert, acc.alerts.icmp_covert
                ));
            }
            if acc.alerts.web > 0 {
                acc.reasons
                    .push(format!("Web 攻击告警 {} 条", acc.alerts.web));
            }
            if acc.alerts.beacon > 0 {
                acc.reasons
                    .push(format!("心跳周期特征 {} 条", acc.alerts.beacon));
            }
            if acc.alerts.scan > 0 {
                acc.reasons.push(format!("扫描行为 {} 条", acc.alerts.scan));
            }
            if acc.alerts.port_mismatch > 0 {
                acc.reasons
                    .push(format!("非标端口错配 {} 条", acc.alerts.port_mismatch));
            }
            if acc.http_total >= 5 && cand.err_rate >= 0.4 {
                acc.reasons
                    .push(format!("HTTP 4xx/5xx 比例 {:.0}%", cand.err_rate * 100.0));
            }
            if acc.bytes_sent >= 100_000 && cand.ratio >= 5.0 {
                acc.reasons.push(format!("高上行比 ({:.1}x)", cand.ratio));
            }
            if acc.long_conn_count > 0 {
                acc.reasons
                    .push(format!("长连接 {} 条", acc.long_conn_count));
            }
            let risk_level = if cand.risk_score >= 75 || acc.max_alert_sev >= 3 {
                Severity::Critical
            } else if cand.risk_score >= 50 || acc.max_alert_sev == 2 {
                Severity::High
            } else {
                severity_from_score(cand.risk_score)
            };
            EndpointRisk {
                ip: cand.ip.to_string(),
                risk_score: cand.risk_score,
                risk_level,
                bytes_sent: acc.bytes_sent,
                bytes_recv: acc.bytes_recv,
                upload_download_ratio: cand.ratio,
                stream_count: acc.stream_count,
                unique_peers: acc.peers.len(),
                unique_dst_ports: acc.dst_ports.len(),
                http_total: acc.http_total,
                http_4xx: acc.http_4xx,
                http_5xx: acc.http_5xx,
                err_rate: cand.err_rate,
                long_conn_count: acc.long_conn_count,
                alerts: acc.alerts,
                reasons: acc.reasons,
                sample_stream_id: acc.sample_stream_id,
                first_frame: acc.first_frame,
            }
        })
        .collect();
    report.total_endpoints = ep_total;
    report.endpoints_truncated = ep_trunc;
    report.endpoints = rows;
    report
}

#[derive(Default)]
struct BeaconScratch {
    deltas: Vec<f64>,
    median_buf: Vec<f64>,
    dev_buf: Vec<f64>,
    size_buf: Vec<f64>,
}

struct BeaconMetrics {
    span_ms: u64,
    median_ms: f64,
    mean_ms: f64,
    madm_ms: f64,
    jitter_ratio: f64,
    size_cv: f64,
    score: f32,
    severity: Severity,
    infra_downgraded: bool,
}

/// Evaluate periodicity using reusable scratch buffers without allocating the
/// final result or formatting strings until the candidate is confirmed.
fn compute_beacon_metrics(
    key: BeaconKey,
    samples: &[BeaconSample],
    scratch: &mut BeaconScratch,
) -> Option<BeaconMetrics> {
    if samples.len() < 4 {
        return None;
    }
    let span_ms = samples.last()?.0.saturating_sub(samples.first()?.0).max(0) as u64;
    if span_ms < 5_000 {
        return None;
    }
    scratch.deltas.clear();
    for w in samples.windows(2) {
        let dt = (w[1].0 - w[0].0) as f64;
        if dt > 0.0 {
            scratch.deltas.push(dt);
        }
    }
    if scratch.deltas.len() < 3 {
        return None;
    }
    let mean_ms = scratch.deltas.iter().sum::<f64>() / scratch.deltas.len() as f64;
    scratch.median_buf.clear();
    scratch.median_buf.extend_from_slice(&scratch.deltas);
    let median_ms = median_f64(&mut scratch.median_buf);
    if median_ms < 500.0 {
        return None;
    }
    scratch.dev_buf.clear();
    scratch
        .dev_buf
        .extend(scratch.deltas.iter().map(|d| (d - median_ms).abs()));
    let madm_ms = median_f64(&mut scratch.dev_buf);
    let jitter_ratio = madm_ms / median_ms;
    if jitter_ratio > 0.35 {
        return None;
    }

    // Payload size consistency (MAD / median)
    scratch.size_buf.clear();
    scratch.size_buf.extend(samples.iter().map(|s| s.1 as f64));
    let med_size = median_f64(&mut scratch.size_buf);
    let size_cv = if med_size > 0.0 {
        scratch.dev_buf.clear();
        scratch
            .dev_buf
            .extend(samples.iter().map(|s| (s.1 as f64 - med_size).abs()));
        median_f64(&mut scratch.dev_buf) / med_size
    } else {
        0.0
    };

    let consistency = (1.0 - jitter_ratio.min(1.0)) as f32;
    let size_bonus = if size_cv <= 0.25 { 0.1 } else { 0.0 };
    let count_bonus = ((samples.len().min(30) as f32) / 30.0) * 0.15;
    let raw_score = (consistency * 0.75 + size_bonus + count_bonus).clamp(0.0, 1.0);
    let (score, severity, infra_downgraded) = if is_infra_periodic_port(key.proto, key.dst_port) {
        ((raw_score * 0.4).clamp(0.0, 1.0), Severity::Low, true)
    } else {
        let sev = if jitter_ratio <= 0.15 && samples.len() >= 5 {
            Severity::High
        } else {
            Severity::Medium
        };
        (raw_score, sev, false)
    };
    Some(BeaconMetrics {
        span_ms,
        median_ms,
        mean_ms,
        madm_ms,
        jitter_ratio,
        size_cv,
        score,
        severity,
        infra_downgraded,
    })
}

fn beacon_group_should_evict(
    key: &BeaconKey,
    group: &mut BeaconGroup,
    scratch: &mut BeaconScratch,
) -> bool {
    group.samples.sort_by_key(|s| s.0);
    if compute_beacon_metrics(*key, &group.samples, scratch).is_some() {
        group.protected = true;
        false
    } else {
        true
    }
}

fn evaluate_beacon_samples(
    key: BeaconKey,
    samples: &[BeaconSample],
    source: &str,
    scratch: &mut BeaconScratch,
) -> Option<BeaconCandidate> {
    let metrics = compute_beacon_metrics(key, samples, scratch)?;
    let step = (samples.len() / MAX_BEACON_PULSE_POINTS).max(1);
    let pulses: Vec<BeaconPulse> = samples
        .iter()
        .step_by(step)
        .take(MAX_BEACON_PULSE_POINTS)
        .map(|s| BeaconPulse {
            t_sec: (s.0 as f32) / 1000.0,
            bytes: s.1,
        })
        .collect();
    let note = if metrics.infra_downgraded {
        Some("常见基础设施周期协议端口，已降权（不计入端点风险分）".to_string())
    } else {
        None
    };

    Some(BeaconCandidate {
        src_ip: key.src.to_string(),
        dst_ip: key.dst.to_string(),
        dst_port: key.dst_port,
        proto: format!("{:?}", key.proto),
        sample_count: samples.len(),
        span_ms: metrics.span_ms,
        median_interval_ms: metrics.median_ms,
        mean_interval_ms: metrics.mean_ms,
        madm_ms: metrics.madm_ms,
        jitter_ratio: metrics.jitter_ratio,
        size_cv: metrics.size_cv,
        bucket: BeaconBucket::from_median_ms(metrics.median_ms),
        score: metrics.score,
        severity: metrics.severity,
        source: source.to_string(),
        sample_stream_id: samples[0].2,
        first_frame: samples[0].3,
        note,
        pulses,
    })
}

// ---------------------------------------------------------------------------
// Storyline builder & Markdown renderer
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn build_storyline(
    file: String,
    index: &CaptureIndex,
    intel: &IntelReport,
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    tunnel_findings: &[TunnelFinding],
    sql_blinds: &[SqlBlindResult],
    dns_coverts: &[DnsCovertChannel],
    icmp_coverts: &[IcmpCovertResult],
    artifacts: &[ExtractedArtifact],
    clues: &[ClueHit],
) -> StorylineReport {
    let mut events = Vec::new();
    // Resolve stream endpoints lazily via O(1) dense/sparse lookup so an
    // empty storyline never pre-formats IP strings for every stream (FW-30).
    let mut stream_lookup = StreamLookup::new(index);

    let ts_for_frame = |frame_1b: Option<u32>| -> Option<i64> {
        let f = frame_1b?.checked_sub(1)?;
        ts_ms_for_packet(index, f)
    };

    for sc in &intel.scans {
        let conf = if sc.distinct_count >= 30 {
            "高"
        } else {
            "中"
        };
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Recon,
            severity: sc.severity,
            title: format!("{} -> {}", sc.kind, sc.target),
            detail: format!(
                "来源 {} 探测了 {} 个不同目标/端口",
                sc.src_ip, sc.distinct_count
            ),
            src_ip: Some(sc.src_ip.clone()),
            dst_ip: Some(sc.target.clone()),
            stream_id: Some(sc.sample_stream_id),
            frame_number: Some(sc.first_frame),
            ts_rel_ms: ts_for_frame(Some(sc.first_frame)),
            source_module: "intel.scan".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "发现 (Discovery)".to_string(),
                tactic_id: "TA0007".to_string(),
                technique_id: "T1046".to_string(),
                technique_name: "网络服务发现".to_string(),
                confidence: conf.to_string(),
                evidence: format!(
                    "{} -> {}（{} 个目标/端口）",
                    sc.kind, sc.target, sc.distinct_count
                ),
            }],
        });
    }

    for wf in web_findings {
        let stage = match wf.category {
            WebVulnCategory::Rce | WebVulnCategory::Ssti | WebVulnCategory::Deserialization => {
                StorylineStage::Execution
            }
            WebVulnCategory::FileUpload => StorylineStage::Persistence,
            WebVulnCategory::InfoLeak => StorylineStage::Clue,
            _ => StorylineStage::InitialAccess,
        };
        let conf = match wf.severity {
            Severity::Critical | Severity::High => "高",
            Severity::Medium => "中",
            Severity::Low => "低",
        };
        let attack_mappings = match wf.category {
            WebVulnCategory::Sqli
            | WebVulnCategory::Rce
            | WebVulnCategory::Ssti
            | WebVulnCategory::Xxe
            | WebVulnCategory::Ssrf
            | WebVulnCategory::Lfi
            | WebVulnCategory::Deserialization
            | WebVulnCategory::Xss => vec![AttackMapping {
                tactic: "初始访问 (Initial Access)".to_string(),
                tactic_id: "TA0001".to_string(),
                technique_id: "T1190".to_string(),
                technique_name: "利用面向公众的应用".to_string(),
                confidence: conf.to_string(),
                evidence: format!("{} | {}", wf.category.label(), wf.rule),
            }],
            WebVulnCategory::FileUpload => vec![AttackMapping {
                tactic: "持久化 (Persistence)".to_string(),
                tactic_id: "TA0003".to_string(),
                technique_id: "T1505.003".to_string(),
                technique_name: "Web Shell".to_string(),
                confidence: conf.to_string(),
                evidence: format!("{} | {}", wf.category.label(), wf.rule),
            }],
            WebVulnCategory::InfoLeak => vec![AttackMapping {
                tactic: "凭证访问 (Credential Access)".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1552".to_string(),
                technique_name: "未保护的凭证与敏感信息".to_string(),
                confidence: conf.to_string(),
                evidence: format!("{} | {}", wf.category.label(), wf.rule),
            }],
        };
        let (src, dst) = stream_lookup
            .get(wf.stream_id)
            .map(|st| (Some(st.src_ip.to_string()), Some(st.dst_ip.to_string())))
            .unwrap_or((None, None));
        let frame_1b = wf.frame_number;
        events.push(StorylineEvent {
            id: 0,
            stage,
            severity: wf.severity,
            title: format!("[{}] {} {}", wf.category.label(), wf.method, wf.path),
            detail: format!("{} | 命中：{}", wf.location, wf.rule),
            src_ip: src,
            dst_ip: dst,
            stream_id: Some(wf.stream_id),
            frame_number: frame_1b,
            ts_rel_ms: ts_for_frame(frame_1b),
            source_module: "web_audit".to_string(),
            attack_mappings,
        });
    }

    for ws in webshell_findings {
        let stage = match ws.family {
            WebshellFamily::OneLiner if ws.variant.contains("Dropper") => {
                StorylineStage::Persistence
            }
            _ => StorylineStage::Execution,
        };
        let sev = match ws.confidence {
            WebshellConfidence::Confirmed => Severity::Critical,
            WebshellConfidence::High => Severity::High,
            WebshellConfidence::Medium => Severity::Medium,
        };
        let (src, dst) = stream_lookup
            .get(ws.stream_id)
            .map(|st| (Some(st.src_ip.to_string()), Some(st.dst_ip.to_string())))
            .unwrap_or((None, None));
        let mut detail = format!("加密={} 置信度={}", ws.cipher, ws.confidence.label());
        if let Some(ref k) = ws.matched_key {
            detail.push_str(&format!(" 密钥={k}"));
        }
        if let Some(ref dr) = ws.decrypted_request {
            let s: String = dr.chars().take(120).collect();
            detail.push_str(&format!(" | 请求: {s}"));
        }
        events.push(StorylineEvent {
            id: 0,
            stage,
            severity: sev,
            title: format!("{} {}{}", ws.variant, ws.host, ws.path),
            detail,
            src_ip: src,
            dst_ip: dst,
            stream_id: Some(ws.stream_id),
            frame_number: ws.frame_number,
            ts_rel_ms: ts_for_frame(ws.frame_number),
            source_module: "webshell".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "持久化 (Persistence)".to_string(),
                tactic_id: "TA0003".to_string(),
                technique_id: "T1505.003".to_string(),
                technique_name: "Web Shell".to_string(),
                confidence: ws.confidence.label().to_string(),
                evidence: format!("{} ({})", ws.variant, ws.cipher),
            }],
        });
    }

    for tn in tunnel_findings {
        let sev = match tn.confidence {
            WebshellConfidence::Confirmed => Severity::Critical,
            WebshellConfidence::High => Severity::High,
            WebshellConfidence::Medium => Severity::Medium,
        };
        let (src, dst) = stream_lookup
            .get(tn.stream_id)
            .map(|st| (Some(st.src_ip.to_string()), Some(st.dst_ip.to_string())))
            .unwrap_or((None, None));
        let (tech_id, tech_name) = match tn.kind {
            crate::webshell::TunnelKind::Suo5
            | crate::webshell::TunnelKind::ReGeorg
            | crate::webshell::TunnelKind::CobaltStrike => ("T1071.001", "应用层协议：Web 协议"),
            crate::webshell::TunnelKind::Socks4
            | crate::webshell::TunnelKind::Socks5
            | crate::webshell::TunnelKind::Frp
            | crate::webshell::TunnelKind::Chisel => ("T1572", "协议隧道"),
        };
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::C2,
            severity: sev,
            title: format!("代理隧道 {} ({})", tn.kind.label(), tn.endpoint),
            detail: tn.indicators.join("；"),
            src_ip: src,
            dst_ip: dst,
            stream_id: Some(tn.stream_id),
            frame_number: tn.frame_number,
            ts_rel_ms: ts_for_frame(tn.frame_number),
            source_module: "tunnel".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "命令与控制 (Command and Control)".to_string(),
                tactic_id: "TA0011".to_string(),
                technique_id: tech_id.to_string(),
                technique_name: tech_name.to_string(),
                confidence: tn.confidence.label().to_string(),
                evidence: format!("{} ({})", tn.kind.label(), tn.endpoint),
            }],
        });
    }

    for bc in &intel.beacons {
        let (tech_id, tech_name) = if DNS_PORTS.contains(&bc.dst_port) {
            ("T1071.004", "应用层协议：DNS")
        } else if is_web_service_port(bc.dst_port) {
            ("T1071.001", "应用层协议：Web 协议")
        } else {
            ("T1071", "应用层协议")
        };
        let conf = match bc.severity {
            Severity::Critical | Severity::High => "高",
            Severity::Medium => "中",
            Severity::Low => "低",
        };
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::C2,
            severity: bc.severity,
            title: format!(
                "心跳周期 {}:{} ({})",
                bc.dst_ip,
                bc.dst_port,
                bc.bucket.label()
            ),
            detail: format!(
                "间隔中位数={:.1}s 相对抖动={:.2} 样本={} ({})",
                bc.median_interval_ms / 1000.0,
                bc.jitter_ratio,
                bc.sample_count,
                bc.source
            ),
            src_ip: Some(bc.src_ip.clone()),
            dst_ip: Some(bc.dst_ip.clone()),
            stream_id: Some(bc.sample_stream_id),
            frame_number: Some(bc.first_frame),
            ts_rel_ms: ts_for_frame(Some(bc.first_frame)),
            source_module: "intel.beacon".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "命令与控制 (Command and Control)".to_string(),
                tactic_id: "TA0011".to_string(),
                technique_id: tech_id.to_string(),
                technique_name: tech_name.to_string(),
                confidence: conf.to_string(),
                evidence: format!(
                    "周期心跳 {:.1}s（抖动 {:.2}，样本 {}）",
                    bc.median_interval_ms / 1000.0,
                    bc.jitter_ratio,
                    bc.sample_count
                ),
            }],
        });
    }

    for sb in sql_blinds {
        let first_frame = sb
            .first_frame
            .or_else(|| sb.positions.first().and_then(|c| c.frame_number));
        let resolved_sid = sb.stream_id.or_else(|| {
            first_frame
                .and_then(|f| f.checked_sub(1))
                .and_then(|idx| index.packets.get(idx as usize))
                .map(|rec| rec.stream_id)
                .filter(|&sid| sid != crate::model::NO_STREAM)
        });
        let (src, dst) = resolved_sid
            .and_then(|sid| stream_lookup.get(sid))
            .map(|st| (Some(st.src_ip.to_string()), Some(st.dst_ip.to_string())))
            .unwrap_or_else(|| (Some(sb.host.clone()), None));
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Exfiltration,
            severity: Severity::High,
            title: format!("SQL 盲注还原 ({}{})", sb.host, sb.path),
            detail: format!("还原文本: {}（{} 字符）", sb.recovered, sb.positions.len()),
            src_ip: src,
            dst_ip: dst,
            stream_id: resolved_sid,
            frame_number: first_frame,
            ts_rel_ms: ts_for_frame(first_frame),
            source_module: "ctf.sqli".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "初始访问 (Initial Access)".to_string(),
                tactic_id: "TA0001".to_string(),
                technique_id: "T1190".to_string(),
                technique_name: "利用面向公众的应用".to_string(),
                confidence: "高".to_string(),
                evidence: format!("SQL 盲注还原（{} 字符）", sb.positions.len()),
            }],
        });
    }

    for dc in dns_coverts {
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Exfiltration,
            severity: Severity::High,
            title: format!("DNS 隐蔽信道 ({})", dc.base_domain),
            detail: format!("查询={} 解码={}", dc.query_count, dc.encoding_guess),
            src_ip: None,
            dst_ip: Some(dc.base_domain.clone()),
            stream_id: None,
            frame_number: dc.first_frame,
            ts_rel_ms: ts_for_frame(dc.first_frame),
            source_module: "ctf.dns".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "数据外泄 (Exfiltration)".to_string(),
                tactic_id: "TA0010".to_string(),
                technique_id: "T1048".to_string(),
                technique_name: "通过替代协议外泄".to_string(),
                confidence: "高".to_string(),
                evidence: format!(
                    "DNS 隐蔽信道：{}（{} 查询）",
                    dc.base_domain, dc.query_count
                ),
            }],
        });
    }

    for ic in icmp_coverts {
        let parsed_ips = parse_icmp_mode_ips(&ic.mode);
        let src_ip = ic
            .src_ip
            .clone()
            .or_else(|| parsed_ips.map(|(s, _)| s.to_string()));
        let dst_ip = ic
            .dst_ip
            .clone()
            .or_else(|| parsed_ips.map(|(_, d)| d.to_string()));
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Exfiltration,
            severity: Severity::High,
            title: format!("ICMP 隐蔽信道 ({})", ic.mode),
            detail: format!(
                "包数={} 编码={} 预览={}",
                ic.packet_count, ic.encoding_guess, ic.decoded_preview
            ),
            src_ip,
            dst_ip,
            stream_id: None,
            frame_number: ic.first_frame,
            ts_rel_ms: ts_for_frame(ic.first_frame),
            source_module: "ctf.icmp".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "数据外泄 (Exfiltration)".to_string(),
                tactic_id: "TA0010".to_string(),
                technique_id: "T1048".to_string(),
                technique_name: "通过替代协议外泄".to_string(),
                confidence: "高".to_string(),
                evidence: format!("ICMP 隐蔽信道：{}（{} 包）", ic.mode, ic.packet_count),
            }],
        });
    }

    for art in artifacts {
        if art.risks.is_empty() {
            continue;
        }
        let sev = if art
            .risks
            .iter()
            .any(|r| matches!(r, ArtifactRisk::PolyglotTail | ArtifactRisk::Executable))
        {
            Severity::High
        } else {
            Severity::Medium
        };
        let (src, dst, first_frame) = match stream_lookup.get(art.stream_id) {
            Some(st) => (
                Some(st.src_ip.to_string()),
                Some(st.dst_ip.to_string()),
                Some(st.first_pkt.saturating_add(1)),
            ),
            None => (None, None, None),
        };
        let sha_prefix: String = art.sha256.chars().take(12).collect();
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Clue,
            severity: sev,
            title: format!("可疑提取文件：{} ({:?})", art.filename, art.risks),
            detail: format!(
                "SHA256={} | {} B | {}",
                sha_prefix, art.size, art.detected_mime
            ),
            src_ip: src,
            dst_ip: dst,
            stream_id: Some(art.stream_id),
            frame_number: first_frame,
            ts_rel_ms: ts_for_frame(first_frame),
            source_module: "extract".to_string(),
            attack_mappings: Vec::new(),
        });
    }

    let total_clues = clues.len();
    let clues_truncated = total_clues > MAX_STORYLINE_CLUES;
    for cl in clues.iter().take(MAX_STORYLINE_CLUES) {
        let sev = match cl.kind {
            ClueKind::Flag | ClueKind::Credential => Severity::High,
            _ => Severity::Medium,
        };
        let attack_mappings = match cl.kind {
            ClueKind::Flag | ClueKind::Credential => vec![AttackMapping {
                tactic: "凭证访问 (Credential Access)".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1552".to_string(),
                technique_name: "未保护的凭证与敏感信息".to_string(),
                confidence: "中".to_string(),
                evidence: format!("{:?} ({})", cl.kind, cl.source),
            }],
            _ => Vec::new(),
        };
        events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Clue,
            severity: sev,
            title: format!("[{:?}] {} ({})", cl.kind, cl.matched, cl.source),
            detail: cl.snippet.clone(),
            src_ip: None,
            dst_ip: None,
            stream_id: cl.stream_id,
            frame_number: cl.frame_number,
            ts_rel_ms: ts_for_frame(cl.frame_number),
            source_module: "search".to_string(),
            attack_mappings,
        });
    }

    events.sort_by(|a, b| {
        a.frame_number
            .unwrap_or(u32::MAX)
            .cmp(&b.frame_number.unwrap_or(u32::MAX))
            .then_with(|| a.stage.cmp(&b.stage))
            .then_with(|| {
                a.stream_id
                    .unwrap_or(u32::MAX)
                    .cmp(&b.stream_id.unwrap_or(u32::MAX))
            })
    });

    let total_events = events.len();
    let truncated = total_events > MAX_STORYLINE_EVENTS;
    if truncated {
        events.truncate(MAX_STORYLINE_EVENTS);
    }
    for (i, ev) in events.iter_mut().enumerate() {
        ev.id = i + 1;
    }

    let high_ep = intel
        .endpoints
        .iter()
        .filter(|e| matches!(e.risk_level, Severity::High | Severity::Critical))
        .count();
    let total_beacons = intel.total_beacons.max(intel.beacons.len());
    let total_scans = intel.total_scans.max(intel.scans.len());
    let top_lists_truncated = intel.endpoints.len() > MAX_STORYLINE_TOP_LIST
        || intel.endpoints_truncated
        || total_beacons > MAX_STORYLINE_TOP_LIST
        || total_scans > MAX_STORYLINE_TOP_LIST;
    let has_degradation = intel.packet_fallback_skipped
        || intel.beacon_samples_truncated
        || intel.beacon_keys_truncated
        || intel.beacons_truncated
        || intel.sni_truncated
        || intel.endpoint_accumulator_truncated
        || intel.stream_tracker_truncated
        || intel.scan_accumulator_truncated
        || intel.tracker_items_truncated;
    let degrade_suffix = if has_degradation {
        "（部分检测受上限影响已降级，详见提示）"
    } else {
        ""
    };
    let summary = format!(
        "共梳理 {} 个攻击线事件（高危/严重端点 {} 个，心跳周期 {} 组，扫描 {} 组，代理隧道 {} 条，Webshell {} 条）。{}",
        total_events,
        high_ep,
        total_beacons,
        total_scans,
        tunnel_findings.len(),
        webshell_findings.len(),
        degrade_suffix,
    );

    StorylineReport {
        file,
        format: format!("{:?}", index.format),
        stats: index.stats.clone(),
        summary,
        top_endpoints: intel
            .endpoints
            .iter()
            .take(MAX_STORYLINE_TOP_LIST)
            .cloned()
            .collect(),
        beacons: intel
            .beacons
            .iter()
            .take(MAX_STORYLINE_TOP_LIST)
            .cloned()
            .collect(),
        scans: intel
            .scans
            .iter()
            .take(MAX_STORYLINE_TOP_LIST)
            .cloned()
            .collect(),
        events,
        total_events,
        truncated,
        total_clues,
        clues_truncated,
        top_lists_truncated,
        packet_fallback_skipped: intel.packet_fallback_skipped,
        beacon_samples_truncated: intel.beacon_samples_truncated,
        beacon_keys_truncated: intel.beacon_keys_truncated,
        beacons_truncated: intel.beacons_truncated,
        sni_truncated: intel.sni_truncated,
        endpoint_accumulator_truncated: intel.endpoint_accumulator_truncated,
        stream_tracker_truncated: intel.stream_tracker_truncated,
        scan_accumulator_truncated: intel.scan_accumulator_truncated,
        tracker_items_truncated: intel.tracker_items_truncated,
    }
}

/// Map ATT&CK for ICS tactic names emitted by the ICS/IoV analyzers to their
/// ICS tactic IDs and localized labels. Unknown tactics are preserved verbatim.
fn ics_tactic_mapping(tactic: &str) -> (&'static str, String) {
    let key = tactic.trim().to_ascii_lowercase();
    match key.as_str() {
        "initial access" => ("TA0108", "初始访问 (Initial Access)".to_string()),
        "execution" => ("TA0104", "执行 (Execution)".to_string()),
        "persistence" => ("TA0110", "持久化 (Persistence)".to_string()),
        "privilege escalation" => ("TA0111", "权限提升 (Privilege Escalation)".to_string()),
        "evasion" | "defense evasion" => ("TA0103", "规避 (Evasion)".to_string()),
        "discovery" => ("TA0102", "发现 (Discovery)".to_string()),
        "lateral movement" => ("TA0109", "横向移动 (Lateral Movement)".to_string()),
        "collection" => ("TA0100", "收集 (Collection)".to_string()),
        "command and control" => ("TA0101", "命令与控制 (Command and Control)".to_string()),
        "inhibit response function" => (
            "TA0107",
            "抑制响应功能 (Inhibit Response Function)".to_string(),
        ),
        "impair process control" => (
            "TA0106",
            "破坏过程控制 (Impair Process Control)".to_string(),
        ),
        "impact" => ("TA0105", "影响 (Impact)".to_string()),
        "credential access" => ("TA0006", "凭据访问 (Credential Access)".to_string()),
        _ => ("", tactic.to_string()),
    }
}

fn ics_attack_mapping(tactic: &str, technique: &str) -> (&'static str, String) {
    if technique
        .split('.')
        .next()
        .unwrap_or(technique)
        .eq_ignore_ascii_case("T0859")
    {
        return ("TA0110", "持久化 (Persistence)".to_string());
    }
    ics_tactic_mapping(tactic)
}

fn ics_technique_name(technique_id: &str) -> String {
    let base = technique_id.split('.').next().unwrap_or(technique_id);
    let name = match base {
        "T0831" => "操纵控制 (Manipulation of Control)",
        "T0832" => "操纵视图 (Manipulation of View)",
        "T0836" => "修改参数 (Modify Parameter)",
        "T0840" => "网络连接枚举 (Network Connection Enumeration)",
        "T0843" => "程序下载 (Program Download)",
        "T0846" => "远程系统发现 (Remote System Discovery)",
        "T0814" => "拒绝服务 (Denial of Service)",
        "T0816" => "设备重启/关机 (Device Restart/Shutdown)",
        "T0855" => "未授权命令消息 (Unauthorized Command Message)",
        "T0859" => "有效账户 (Valid Accounts)",
        _ => return format!("ATT&CK for ICS 技术 {technique_id}"),
    };
    name.to_string()
}

fn storyline_stage_for_ics_tactic(attack_tactic: &str, rule_id: &str) -> StorylineStage {
    let tactic = attack_tactic.to_ascii_lowercase();
    if tactic.contains("discovery") || rule_id.contains("SCAN") {
        StorylineStage::Recon
    } else if tactic.contains("credential") || tactic.contains("persistence") {
        StorylineStage::Persistence
    } else if tactic.contains("initial access") {
        StorylineStage::InitialAccess
    } else if tactic.contains("exfiltration") {
        StorylineStage::Exfiltration
    } else if tactic.contains("command and control") {
        StorylineStage::C2
    } else {
        StorylineStage::Execution
    }
}

fn storyline_ts_ms_for_frame(index: &CaptureIndex, frame_1b: u32) -> Option<i64> {
    let frame_idx = frame_1b.checked_sub(1)?;
    ts_ms_for_packet(index, frame_idx)
}

/// Extend an existing [`StorylineReport`] with ICS/OT and automotive/IoV
/// high-risk anomalies mapped to MITRE ATT&CK for ICS.
///
/// Keeps [`build_storyline`] and [`extend_storyline_with_m4`] 100% backward-compatible.
pub fn extend_storyline_with_ics_iov(
    report: &mut StorylineReport,
    index: &CaptureIndex,
    ics: Option<&crate::ics::IcsReport>,
    iov: Option<&crate::iov::IovReport>,
) {
    let mut added = 0usize;
    let mut ics_count = 0usize;
    let mut iov_count = 0usize;

    if let Some(ics) = ics {
        for an in &ics.anomalies {
            let (tactic_id, tactic) = ics_attack_mapping(&an.attack_tactic, &an.attack_technique);
            let confidence = match an.severity {
                Severity::Critical | Severity::High => "高",
                Severity::Medium => "中",
                Severity::Low => "低",
            };
            let stage = storyline_stage_for_ics_tactic(&an.attack_tactic, &an.rule_id);
            report.events.push(StorylineEvent {
                id: 0,
                stage,
                severity: an.severity,
                title: format!("[ICS][{}] {}", an.protocol.label(), an.title),
                detail: format!(
                    "规则={} | {} | {} -> {}:{} | 帧=#{} 次数={} | ATT&CK for ICS: {} ({})",
                    an.rule_id,
                    an.detail,
                    an.src_ip,
                    an.dst_ip,
                    an.dst_port,
                    an.frame_number,
                    an.count,
                    an.attack_tactic,
                    an.attack_technique
                ),
                src_ip: Some(an.src_ip.clone()),
                dst_ip: Some(an.dst_ip.clone()),
                stream_id: an.stream_id,
                frame_number: Some(an.frame_number),
                ts_rel_ms: storyline_ts_ms_for_frame(index, an.frame_number),
                source_module: "ics".to_string(),
                attack_mappings: vec![AttackMapping {
                    tactic,
                    tactic_id: tactic_id.to_string(),
                    technique_id: an.attack_technique.clone(),
                    technique_name: ics_technique_name(&an.attack_technique),
                    confidence: confidence.to_string(),
                    evidence: format!(
                        "{} | {} | 规则 {}（{} 次）",
                        an.protocol.label(),
                        an.title,
                        an.rule_id,
                        an.count
                    ),
                }],
            });
            ics_count += 1;
            added += 1;
        }
    }

    if let Some(iov) = iov {
        for an in &iov.anomalies {
            let (tactic_id, tactic) = ics_attack_mapping(&an.attack_tactic, &an.attack_technique);
            let confidence = match an.severity {
                Severity::Critical | Severity::High => "高",
                Severity::Medium => "中",
                Severity::Low => "低",
            };
            let stage = storyline_stage_for_ics_tactic(&an.attack_tactic, &an.rule_id);
            report.events.push(StorylineEvent {
                id: 0,
                stage,
                severity: an.severity,
                title: format!("[IoV][{}] {}", an.protocol.label(), an.title),
                detail: format!(
                    "规则={} | {} | {} -> {} | 帧=#{} 次数={} | ATT&CK for ICS: {} ({})",
                    an.rule_id,
                    an.detail,
                    an.source,
                    an.target,
                    an.frame_number,
                    an.count,
                    an.attack_tactic,
                    an.attack_technique
                ),
                src_ip: Some(an.source.clone()),
                dst_ip: Some(an.target.clone()),
                stream_id: an.stream_id,
                frame_number: Some(an.frame_number),
                ts_rel_ms: storyline_ts_ms_for_frame(index, an.frame_number),
                source_module: "iov".to_string(),
                attack_mappings: vec![AttackMapping {
                    tactic,
                    tactic_id: tactic_id.to_string(),
                    technique_id: an.attack_technique.clone(),
                    technique_name: ics_technique_name(&an.attack_technique),
                    confidence: confidence.to_string(),
                    evidence: format!(
                        "{} | {} | 规则 {}（{} 次）",
                        an.protocol.label(),
                        an.title,
                        an.rule_id,
                        an.count
                    ),
                }],
            });
            iov_count += 1;
            added += 1;
        }
    }

    if added == 0 {
        return;
    }

    report.events.sort_by(|a, b| {
        a.frame_number
            .unwrap_or(u32::MAX)
            .cmp(&b.frame_number.unwrap_or(u32::MAX))
            .then_with(|| a.stage.cmp(&b.stage))
            .then_with(|| {
                a.stream_id
                    .unwrap_or(u32::MAX)
                    .cmp(&b.stream_id.unwrap_or(u32::MAX))
            })
    });
    report.total_events = report.total_events.saturating_add(added);
    if report.events.len() > MAX_STORYLINE_EVENTS {
        report.events.truncate(MAX_STORYLINE_EVENTS);
        report.truncated = true;
    }
    for (i, ev) in report.events.iter_mut().enumerate() {
        ev.id = i + 1;
    }
    report.summary.push_str(&format!(
        " 附加 ICS/IoV 事件 {added} 条（工控异常 {ics_count}，车联网异常 {iov_count}）。"
    ));
}

/// Extend an existing [`StorylineReport`] with M4 authentication/brute-force,
/// lateral movement, and L2–L3 LAN anomaly events mapped to MITRE ATT&CK.
///
/// Keeps [`build_storyline`] signature 100% backward-compatible.
pub fn extend_storyline_with_m4(
    storyline: &mut StorylineReport,
    auth_report: &crate::auth_lateral::AuthLateralReport,
    lan_report: &crate::lan_anomaly::LanAnomalyReport,
) {
    let mut added = 0usize;
    let mut brute_count = 0usize;
    let mut lateral_count = 0usize;
    let mut lan_count = 0usize;

    for g in &auth_report.groups {
        if !g.is_bruteforce && !g.compromised_suspected {
            continue;
        }
        brute_count += 1;
        let user_label = if g.username.is_empty() {
            "(未知用户)"
        } else {
            &g.username
        };
        let mut mappings = vec![AttackMapping {
            tactic: "凭证访问 (Credential Access)".to_string(),
            tactic_id: "TA0006".to_string(),
            technique_id: "T1110".to_string(),
            technique_name: "暴力破解 (Brute Force)".to_string(),
            confidence: if g.failures >= 10 { "高" } else { "中" }.to_string(),
            evidence: format!(
                "{} 登录 {} 次（失败 {} / 成功 {}）",
                g.protocol, g.attempts, g.failures, g.successes
            ),
        }];
        let sev = if g.compromised_suspected {
            mappings.push(AttackMapping {
                tactic: "横向移动 (Lateral Movement)".to_string(),
                tactic_id: "TA0008".to_string(),
                technique_id: "T1021".to_string(),
                technique_name: "远程服务 (Remote Services)".to_string(),
                confidence: "高".to_string(),
                evidence: format!("{} 爆破后出现成功登录：{user_label}", g.protocol),
            });
            mappings.push(AttackMapping {
                tactic: "初始访问 (Initial Access)".to_string(),
                tactic_id: "TA0001".to_string(),
                technique_id: "T1078".to_string(),
                technique_name: "有效账户 (Valid Accounts)".to_string(),
                confidence: "高".to_string(),
                evidence: format!("失败 {} 次后成功登录：{user_label}", g.failures),
            });
            Severity::Critical
        } else {
            Severity::High
        };
        let title = if g.compromised_suspected {
            format!(
                "{} 爆破疑似失陷：{}:{} ({user_label})",
                g.protocol, g.dst_ip, g.dst_port
            )
        } else {
            format!(
                "{} 认证爆破：{}:{} ({user_label})",
                g.protocol, g.dst_ip, g.dst_port
            )
        };
        storyline.events.push(StorylineEvent {
            id: 0,
            stage: if g.compromised_suspected {
                StorylineStage::Execution
            } else {
                StorylineStage::InitialAccess
            },
            severity: sev,
            title,
            detail: format!(
                "来源={} 尝试={} 失败={} 成功={} 帧=#{}-#{}",
                g.src_ip, g.attempts, g.failures, g.successes, g.first_frame, g.last_frame
            ),
            src_ip: Some(g.src_ip.clone()),
            dst_ip: Some(g.dst_ip.clone()),
            stream_id: None,
            frame_number: Some(g.first_frame),
            ts_rel_ms: None,
            source_module: "auth_lateral".to_string(),
            attack_mappings: mappings,
        });
        added += 1;
    }

    for hint in &auth_report.lateral_hints {
        lateral_count += 1;
        let ports_str = hint
            .ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        storyline.events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::Execution,
            severity: if hint.distinct_target_count >= 5 {
                Severity::High
            } else {
                Severity::Medium
            },
            title: format!(
                "内网横向移动线索：{} -> {} 台主机",
                hint.src_ip, hint.distinct_target_count
            ),
            detail: format!(
                "端口=[{ports_str}] 目标样本={}",
                hint.targets
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            src_ip: Some(hint.src_ip.clone()),
            dst_ip: hint.targets.first().cloned(),
            stream_id: None,
            frame_number: Some(hint.first_frame),
            ts_rel_ms: None,
            source_module: "auth_lateral".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "横向移动 (Lateral Movement)".to_string(),
                tactic_id: "TA0008".to_string(),
                technique_id: "T1021".to_string(),
                technique_name: "远程服务 (Remote Services)".to_string(),
                confidence: if hint.distinct_target_count >= 5 {
                    "高"
                } else {
                    "中"
                }
                .to_string(),
                evidence: format!(
                    "同一内网源触达 {} 个私网目标管理/数据库/SMB 端口",
                    hint.distinct_target_count
                ),
            }],
        });
        added += 1;
    }

    for arp in &lan_report.arp_anomalies {
        if !arp.is_spoof_suspected {
            continue;
        }
        lan_count += 1;
        let gw_note = if arp.is_gateway_hint {
            "（网关）"
        } else {
            ""
        };
        storyline.events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::C2,
            severity: if arp.is_gateway_hint {
                Severity::High
            } else {
                Severity::Medium
            },
            title: format!("ARP 欺骗/MAC 变更{gw_note}：{}", arp.ip),
            detail: format!(
                "MAC=[{}] 变更次数={} 无故ARP={}",
                arp.macs.join(", "),
                arp.mac_changes,
                arp.gratuitous_count
            ),
            src_ip: Some(arp.ip.clone()),
            dst_ip: None,
            stream_id: None,
            frame_number: Some(arp.first_frame),
            ts_rel_ms: None,
            source_module: "lan_anomaly".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "凭证访问 (Credential Access)".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1557.002".to_string(),
                technique_name: "中间人：ARP 缓存投毒".to_string(),
                confidence: if arp.is_gateway_hint && arp.mac_changes > 0 {
                    "高"
                } else {
                    "中"
                }
                .to_string(),
                evidence: format!(
                    "IP {} 关联 {} 个 MAC，变更 {} 次，无故 ARP {} 次",
                    arp.ip,
                    arp.macs.len(),
                    arp.mac_changes,
                    arp.gratuitous_count
                ),
            }],
        });
        added += 1;
    }

    if lan_report.rogue_dhcp_suspected {
        lan_count += 1;
        let first_frame = lan_report
            .dhcp_servers
            .iter()
            .map(|s| s.first_frame)
            .min()
            .unwrap_or(1);
        let desc = lan_report
            .dhcp_servers
            .iter()
            .map(|s| format!("{} ({})", s.server_ip, s.server_mac))
            .collect::<Vec<_>>()
            .join(", ");
        storyline.events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::C2,
            severity: Severity::High,
            title: format!(
                "疑似伪造 DHCP 服务器（发现 {} 台）",
                lan_report.dhcp_servers.len()
            ),
            detail: format!("响应服务器：[{desc}]"),
            src_ip: lan_report.dhcp_servers.first().map(|s| s.server_ip.clone()),
            dst_ip: None,
            stream_id: None,
            frame_number: Some(first_frame),
            ts_rel_ms: None,
            source_module: "lan_anomaly".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "凭证访问 (Credential Access)".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1557".to_string(),
                technique_name: "中间人攻击 (Rogue DHCP)".to_string(),
                confidence: "中".to_string(),
                evidence: format!(
                    "检测到 {} 台不同 DHCPv4 服务器下发 OFFER/ACK",
                    lan_report.dhcp_servers.len()
                ),
            }],
        });
        added += 1;
    }

    for redir in &lan_report.icmp_redirects {
        lan_count += 1;
        storyline.events.push(StorylineEvent {
            id: 0,
            stage: StorylineStage::C2,
            severity: Severity::Medium,
            title: format!(
                "ICMP Redirect（code={}）：{} -> 网关 {}",
                redir.code, redir.src_ip, redir.gateway_ip
            ),
            detail: format!(
                "目标={} 内层目标={} 次数={}",
                redir.dst_ip,
                redir.inner_dst_ip.as_deref().unwrap_or("—"),
                redir.count
            ),
            src_ip: Some(redir.src_ip.clone()),
            dst_ip: Some(redir.dst_ip.clone()),
            stream_id: None,
            frame_number: Some(redir.first_frame),
            ts_rel_ms: None,
            source_module: "lan_anomaly".to_string(),
            attack_mappings: vec![AttackMapping {
                tactic: "凭证访问 (Credential Access)".to_string(),
                tactic_id: "TA0006".to_string(),
                technique_id: "T1557".to_string(),
                technique_name: "中间人攻击 (ICMP Redirect)".to_string(),
                confidence: "中".to_string(),
                evidence: format!(
                    "ICMP Type 5 code {} 重定向至网关 {}（{} 次）",
                    redir.code, redir.gateway_ip, redir.count
                ),
            }],
        });
        added += 1;
    }

    if added == 0 {
        return;
    }

    storyline.events.sort_by(|a, b| {
        a.frame_number
            .unwrap_or(u32::MAX)
            .cmp(&b.frame_number.unwrap_or(u32::MAX))
            .then_with(|| a.stage.cmp(&b.stage))
            .then_with(|| {
                a.stream_id
                    .unwrap_or(u32::MAX)
                    .cmp(&b.stream_id.unwrap_or(u32::MAX))
            })
    });
    storyline.total_events = storyline.total_events.saturating_add(added);
    if storyline.events.len() > MAX_STORYLINE_EVENTS {
        storyline.events.truncate(MAX_STORYLINE_EVENTS);
        storyline.truncated = true;
    }
    for (i, ev) in storyline.events.iter_mut().enumerate() {
        ev.id = i + 1;
    }
    storyline.summary.push_str(&format!(
        " 附加 M4 事件 {added} 条（认证爆破/失陷 {brute_count}，横向移动 {lateral_count}，内网异常 {lan_count}）。"
    ));
}

pub fn render_storyline_markdown(report: &StorylineReport) -> String {
    let mut out = String::new();
    out.push_str("# futilewire 离线攻击线报告\n\n");
    out.push_str(&format!("- 文件：`{}`\n", md_escape_cell(&report.file)));
    out.push_str(&format!("- 格式：`{}`\n", md_escape_cell(&report.format)));
    out.push_str(&format!("- 数据包：{}\n", report.stats.packet_count));
    out.push_str(&format!(
        "- 时长：{:.2} s\n",
        report.stats.duration_ms as f64 / 1000.0
    ));
    out.push_str(&format!("- 摘要：{}\n\n", md_escape_cell(&report.summary)));
    let deg_notes = report.degradation_notes();
    if !deg_notes.is_empty() {
        out.push_str(&format!(
            "> 降级提示：{}。\n\n",
            md_escape_cell(&deg_notes.join("；"))
        ));
    }

    if !report.top_endpoints.is_empty() {
        out.push_str(&format!("## 高风险端点 TOP {MAX_STORYLINE_TOP_LIST}\n\n"));
        out.push_str(
            "| IP | 风险分 | 等级 | 发送/接收 (B) | 告警数 | 依据 |\n|---|---|---|---|---|---|\n",
        );
        for e in &report.top_endpoints {
            let reason = if e.reasons.is_empty() {
                "-".to_string()
            } else {
                e.reasons.join("；")
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {}/{} | {} | {} |\n",
                md_escape_cell(&e.ip),
                e.risk_score,
                e.risk_level.label(),
                e.bytes_sent,
                e.bytes_recv,
                e.alerts.total(),
                md_escape_cell(&reason)
            ));
        }
        out.push('\n');
    }

    if !report.beacons.is_empty() {
        out.push_str("## 心跳周期候选 (RITA 改进版)\n\n");
        out.push_str("| 源 -> 目标 | 协议 | 分桶 | 中位间隔 | 相对抖动 | 样本 | 评分 |\n|---|---|---|---|---|---|---|\n");
        for b in &report.beacons {
            out.push_str(&format!(
                "| `{}` -> `{}:{}` | {} | {} | {:.2}s | {:.3} | {} | {:.2} |\n",
                md_escape_cell(&b.src_ip),
                md_escape_cell(&b.dst_ip),
                b.dst_port,
                md_escape_cell(&b.proto),
                b.bucket.label(),
                b.median_interval_ms / 1000.0,
                b.jitter_ratio,
                b.sample_count,
                b.score
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!("## 因果时序事件 ({})\n\n", report.events.len()));
    if report.truncated || report.clues_truncated || report.top_lists_truncated {
        let mut notes = Vec::new();
        if report.truncated {
            notes.push(format!(
                "总事件数 {}，仅导出前 {} 条",
                report.total_events,
                report.events.len()
            ));
        }
        if report.clues_truncated {
            notes.push(format!(
                "线索共 {} 条，仅纳入前 {} 条",
                report.total_clues, MAX_STORYLINE_CLUES
            ));
        }
        if report.top_lists_truncated {
            notes.push(format!(
                "端点/心跳/扫描概览表仅展示 TOP {MAX_STORYLINE_TOP_LIST}"
            ));
        }
        out.push_str(&format!(
            "> 提示：{}。\n\n",
            md_escape_cell(&notes.join("；"))
        ));
    }
    if report.events.is_empty() {
        out.push_str("未发现显著攻击或异常事件。\n");
    } else {
        for ev in &report.events {
            let loc = match (ev.frame_number, ev.stream_id) {
                (Some(f), Some(s)) => format!("帧 #{f} / 流 #{s}"),
                (Some(f), None) => format!("帧 #{f}"),
                (None, Some(s)) => format!("流 #{s}"),
                (None, None) => "-".to_string(),
            };
            let attack_tag = if ev.attack_mappings.is_empty() {
                String::new()
            } else {
                let tags: Vec<String> = ev
                    .attack_mappings
                    .iter()
                    .map(|m| {
                        format!(
                            "{}/{}",
                            md_escape_cell(&m.tactic_id),
                            md_escape_cell(&m.technique_id)
                        )
                    })
                    .collect();
                format!(" `[ATT&CK: {}]`", tags.join(", "))
            };
            out.push_str(&format!(
                "- **#{} [{} | {}]**{} {}（{}，来源 `{}`）\n  - {}\n",
                ev.id,
                ev.stage.label(),
                ev.severity.label(),
                attack_tag,
                md_escape_cell(&ev.title),
                loc,
                md_escape_cell(&ev.source_module),
                md_escape_cell(&ev.detail)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CaptureFormat, CaptureStats, PacketMeta, PacketRecord, StreamSummary, proto,
    };
    use std::net::Ipv4Addr;

    fn mk_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn mk_beacon_index(intervals_ms: &[u64], noise_streams: usize) -> CaptureIndex {
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        let mut t_us: i64 = 1_000_000;
        let c2_src = mk_ip(10, 0, 0, 42);
        let c2_dst = mk_ip(198, 51, 100, 9);

        for (i, &dt) in intervals_ms.iter().enumerate() {
            let pkt_idx = packets.len() as u32;
            let sid = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: t_us,
                caplen: 120,
                origlen: 120,
                stream_id: sid,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id: sid,
                proto_stream_ord: sid,
                proto: TransportProto::Tcp,
                src_ip: c2_src,
                dst_ip: c2_dst,
                src_port: 50000 + i as u16,
                dst_port: 8443,
                packet_count: 2,
                bytes_a2b: 256,
                bytes_b2a: 128,
                first_pkt: pkt_idx,
                last_pkt: pkt_idx,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            });
            t_us += (dt as i64) * 1000;
        }

        // Add normal background hosts with random non-periodic traffic
        for i in 0..noise_streams {
            let pkt_idx = packets.len() as u32;
            let sid = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 37_000,
                caplen: 500,
                origlen: 500,
                stream_id: sid,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id: sid,
                proto_stream_ord: sid,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 0, 1, (i % 20 + 1) as u8),
                dst_ip: mk_ip(93, 184, 216, 34),
                src_port: 40000 + i as u16,
                dst_port: 443,
                packet_count: 5,
                bytes_a2b: 400,
                bytes_b2a: 4000,
                first_pkt: pkt_idx,
                last_pkt: pkt_idx,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            });
        }

        // Add a non-standard port HTTP stream + rare IP SNI
        let pkt_idx = packets.len() as u32;
        let sid = streams.len() as u32;
        packets.push(PacketRecord {
            file_offset: 0,
            ts_rel_us: 200_000_000,
            caplen: 200,
            origlen: 200,
            stream_id: sid,
            proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
            link_type: 1,
        });
        streams.push(StreamSummary {
            id: sid,
            proto_stream_ord: sid,
            proto: TransportProto::Tcp,
            src_ip: c2_src,
            dst_ip: mk_ip(203, 0, 113, 55),
            src_port: 55111,
            dst_port: 4444,
            packet_count: 4,
            bytes_a2b: 200,
            bytes_b2a: 200,
            first_pkt: pkt_idx,
            last_pkt: pkt_idx,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        });
        let mut meta = HashMap::new();
        meta.insert(
            pkt_idx,
            PacketMeta {
                tls_sni: Some("203.0.113.55".to_string()),
                ..Default::default()
            },
        );

        CaptureIndex {
            path: std::path::PathBuf::from("synthetic.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            dir_b2a: vec![0u8; packets.len().div_ceil(8)],
            stream_packets: (0..streams.len()).map(|i| vec![i as u32]).collect(),
            ts_missing: vec![0u8; packets.len().div_ceil(8)],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0u8; packets.len()],
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 512 * 1024 * 1024,
            packets,
            meta,
            streams,
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            capture_identity: None,
        }
    }

    #[test]
    fn detects_slow_jittered_beacon_and_ranks_compromised_host_first() {
        // Slow 60s C2 beacon with ~8% jitter (56s..64s) mixed with background noise.
        let intervals = [60_000, 56_000, 63_000, 59_000, 64_000, 61_000, 57_000];
        let index = mk_beacon_index(&intervals, 12);
        let intel = analyze_intel(&index, &[], &[], &[], &[], &[], &[], &[]);

        assert!(!intel.beacons.is_empty(), "expected beacon candidate");
        assert_eq!(intel.beacons[0].src_ip, "10.0.0.42");
        assert_eq!(intel.beacons[0].bucket, BeaconBucket::Slow);
        assert!(intel.beacons[0].jitter_ratio <= 0.15);
        assert_eq!(intel.beacons[0].severity, Severity::High);

        assert!(!intel.port_mismatches.is_empty());
        assert_eq!(intel.port_mismatches[0].dst_port, 4444);
        assert!(!intel.rare_snis.is_empty());

        // Compromised host must rank #1 above background noise hosts.
        assert_eq!(intel.endpoints[0].ip, "10.0.0.42");
        assert!(intel.endpoints[0].risk_score >= 30);

        let storyline = build_storyline(
            "synthetic.pcap".to_string(),
            &index,
            &intel,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert!(!storyline.events.is_empty());
        let md = render_storyline_markdown(&storyline);
        assert!(md.contains("高风险端点 TOP 15"));
        assert!(md.contains("10.0.0.42"));
        assert!(md.contains("心跳周期"));
    }

    #[test]
    fn detects_vertical_port_scan_and_storyline_jump_links() {
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        let src = mk_ip(10, 1, 1, 5);
        let dst = mk_ip(10, 1, 1, 100);
        for p in 1..=20u16 {
            let idx = packets.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (p as i64) * 50_000,
                caplen: 60,
                origlen: 60,
                stream_id: idx,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id: idx,
                proto_stream_ord: idx,
                proto: TransportProto::Tcp,
                src_ip: src,
                dst_ip: dst,
                src_port: 40000 + p,
                dst_port: p,
                packet_count: 1,
                bytes_a2b: 60,
                bytes_b2a: 0,
                first_pkt: idx,
                last_pkt: idx,
                truncated: false,
                app_proto: None,
            });
        }
        let index = CaptureIndex {
            path: std::path::PathBuf::from("scan.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            dir_b2a: vec![0u8; packets.len().div_ceil(8)],
            stream_packets: (0..streams.len()).map(|i| vec![i as u32]).collect(),
            ts_missing: vec![0u8; packets.len().div_ceil(8)],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0u8; packets.len()],
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 512 * 1024 * 1024,
            packets,
            meta: HashMap::new(),
            streams,
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            capture_identity: None,
        };
        let intel = analyze_intel(&index, &[], &[], &[], &[], &[], &[], &[]);
        assert_eq!(intel.scans.len(), 1);
        assert_eq!(intel.scans[0].kind, "垂直端口扫描");
        assert_eq!(intel.scans[0].distinct_count, 20);
        let sl = build_storyline(
            "scan.pcap".to_string(),
            &index,
            &intel,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(sl.events[0].stage, StorylineStage::Recon);
        assert!(sl.events[0].frame_number.is_some());
        assert!(sl.events[0].stream_id.is_some());
    }

    fn mk_empty_index(packets: Vec<PacketRecord>, streams: Vec<StreamSummary>) -> CaptureIndex {
        let pkt_len = packets.len();
        let stream_count = streams.len();
        CaptureIndex {
            path: std::path::PathBuf::from("m10.pcap"),
            format: CaptureFormat::PcapNg,
            base_ts_us: 0,
            dir_b2a: vec![0u8; pkt_len.div_ceil(8)],
            stream_packets: (0..stream_count).map(|_| Vec::new()).collect(),
            ts_missing: vec![0u8; pkt_len.div_ceil(8)],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0x18u8; pkt_len], // PSH+ACK by default
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 512 * 1024 * 1024,
            packets,
            meta: HashMap::new(),
            streams,
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            capture_identity: None,
        }
    }

    fn set_bit(bits: &mut [u8], idx: usize) {
        bits[idx >> 3] |= 1 << (idx & 7);
    }

    #[test]
    fn m10_01_packet_fallback_respects_dir_b2a_and_skips_tcp_ctrl() {
        let src = mk_ip(10, 0, 0, 5);
        let dst = mk_ip(10, 0, 0, 9);
        // Case A: b2a-only periodic stream with EMPTY sparse meta => 0 beacons
        let packets: Vec<PacketRecord> = (0..8)
            .map(|i| PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 10_000_000,
                caplen: 120,
                origlen: 120,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            })
            .collect();
        let streams = vec![StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: src,
            dst_ip: dst,
            src_port: 51000,
            dst_port: 9999,
            packet_count: 8,
            bytes_a2b: 0,
            bytes_b2a: 960,
            first_pkt: 0,
            last_pkt: 7,
            truncated: false,
            app_proto: None,
        }];
        let mut idx = mk_empty_index(packets, streams);
        for i in 0..8 {
            set_bit(&mut idx.dir_b2a, i);
        }
        let report = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert!(
            report.beacons.is_empty(),
            "b2a-only stream must not be flagged as client beacon: {:?}",
            report.beacons
        );

        // Case B: bidirectional interleaved + SYN/pure-ACK noise => only 6 a2b data packets counted
        let mut pkts = Vec::new();
        let mut flags = Vec::new();
        let mut b2a_indices = Vec::new();
        for i in 0..6 {
            let base = (i as i64) * 10_000_000;
            // a2b data packet
            pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: base,
                caplen: 120,
                origlen: 120,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            flags.push(0x18); // PSH+ACK
            // interleaved b2a packet
            b2a_indices.push(pkts.len());
            pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: base + 1_000_000,
                caplen: 120,
                origlen: 120,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            flags.push(0x18);
            // tiny pure ACK noise on a2b
            pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: base + 2_000_000,
                caplen: 54,
                origlen: 54,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            flags.push(0x10);
        }
        let last = (pkts.len() - 1) as u32;
        let st = vec![StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: src,
            dst_ip: dst,
            src_port: 51000,
            dst_port: 9999,
            packet_count: pkts.len() as u32,
            bytes_a2b: 720,
            bytes_b2a: 720,
            first_pkt: 0,
            last_pkt: last,
            truncated: false,
            app_proto: None,
        }];
        let mut idx2 = mk_empty_index(pkts, st);
        idx2.tcp_flags_per_pkt = flags;
        for bi in b2a_indices {
            set_bit(&mut idx2.dir_b2a, bi);
        }
        let rep2 = analyze_intel(&idx2, &[], &[], &[], &[], &[], &[], &[]);
        assert_eq!(rep2.beacons.len(), 1);
        assert_eq!(rep2.beacons[0].sample_count, 6);
        assert_eq!(rep2.beacons[0].median_interval_ms, 10_000.0);
    }

    #[test]
    fn m10_02_scan_filters_normal_https_browsing_and_ftp_data() {
        let client = mk_ip(10, 0, 0, 5);
        // Normal browsing to 12 HTTPS sites (800B up / 50KB down)
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        for i in 0..12u8 {
            let id = i as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 500_000,
                caplen: 100,
                origlen: 100,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Tcp,
                src_ip: client,
                dst_ip: mk_ip(93, 184, 216, 1 + i),
                src_port: 50000 + i as u16,
                dst_port: 443,
                packet_count: 40,
                bytes_a2b: 800,
                bytes_b2a: 50_000,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            });
        }
        // Passive FTP-like bulk downloads across 20 distinct ephemeral ports to same server
        // with `app_proto: None` (matching real `reader.rs` output; M11-01).
        let ftp_srv = mk_ip(10, 0, 0, 20);
        for i in 0..20u16 {
            let id = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: 10_000_000 + (i as i64) * 100_000,
                caplen: 100,
                origlen: 100,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Tcp,
                src_ip: client,
                dst_ip: ftp_srv,
                src_port: 51000 + i,
                dst_port: 30000 + i,
                packet_count: 20,
                bytes_a2b: 200,
                bytes_b2a: 8000,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        let idx = mk_empty_index(packets, streams);
        let rep = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert!(
            rep.scans.is_empty(),
            "normal HTTPS browsing and FTP-DATA should not trigger scans: {:?}",
            rep.scans
        );
        let c = rep.endpoints.iter().find(|e| e.ip == "10.0.0.5").unwrap();
        assert_eq!(c.alerts.scan, 0);
        assert_eq!(c.risk_score, 0);

        // Positive horizontal scan on non-standard port 9999 with tiny unanswered probes
        let mut p2 = Vec::new();
        let mut s2 = Vec::new();
        for i in 0..12u8 {
            let id = i as u32;
            p2.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 10_000,
                caplen: 60,
                origlen: 60,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            s2.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Tcp,
                src_ip: client,
                dst_ip: mk_ip(10, 9, 0, 1 + i),
                src_port: 41000 + i as u16,
                dst_port: 9999,
                packet_count: 1,
                bytes_a2b: 60,
                bytes_b2a: 0,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        let rep2 = analyze_intel(&mk_empty_index(p2, s2), &[], &[], &[], &[], &[], &[], &[]);
        assert_eq!(rep2.scans.len(), 1);
        assert_eq!(rep2.scans[0].kind, "水平主机扫描");
    }

    #[test]
    fn m10_03_missing_timestamp_bitmap_not_treated_as_zero() {
        let packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 0, // missing ts, reader stores 0 and sets ts_missing bit
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 120_000_000,
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            },
        ];
        let streams = vec![StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: mk_ip(10, 0, 0, 1),
            dst_ip: mk_ip(10, 0, 0, 2),
            src_port: 12345,
            dst_port: 80,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: 0,
            last_pkt: 1,
            truncated: false,
            app_proto: None,
        }];
        let mut idx = mk_empty_index(packets, streams);
        set_bit(&mut idx.ts_missing, 0);
        assert!(!idx.packet_has_timestamp(0));
        assert!(idx.packet_has_timestamp(1));
        let rep = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert!(
            rep.long_conns.is_empty(),
            "missing first timestamp must not produce fake 120s long conn: {:?}",
            rep.long_conns
        );
    }

    #[test]
    fn m10_04_icmp_covert_and_domain_host_sqli_attributed() {
        let packets = vec![PacketRecord {
            file_offset: 0,
            ts_rel_us: 5_000_000,
            caplen: 100,
            origlen: 100,
            stream_id: 0,
            proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
            link_type: 1,
        }];
        let streams = vec![StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: mk_ip(10, 0, 0, 1),
            dst_ip: mk_ip(10, 0, 0, 2),
            src_port: 40000,
            dst_port: 80,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: 0,
            last_pkt: 0,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        }];
        let idx = mk_empty_index(packets, streams);
        let icmps = vec![
            // Bracketed mode fallback without structured fields
            IcmpCovertResult {
                mode: "payload_concat [10.0.0.1->10.0.0.2]".to_string(),
                packet_count: 4,
                encoding_guess: "ascii".to_string(),
                raw_len: 4,
                decoded_preview: "flag".to_string(),
                detected_mime: None,
                alt_candidates: Vec::new(),
                payload_truncated: false,
                src_ip: None,
                dst_ip: None,
                first_frame: Some(1),
                decoded_bytes: Vec::new(),
            },
            // Structured single-pair fields without IP suffix in mode
            IcmpCovertResult {
                mode: "payload_concat".to_string(),
                packet_count: 3,
                encoding_guess: "ascii".to_string(),
                raw_len: 3,
                decoded_preview: "abc".to_string(),
                detected_mime: None,
                alt_candidates: Vec::new(),
                payload_truncated: false,
                src_ip: Some("10.0.0.3".to_string()),
                dst_ip: Some("10.0.0.4".to_string()),
                first_frame: Some(1),
                decoded_bytes: Vec::new(),
            },
        ];
        let sqls = vec![SqlBlindResult {
            host: "vuln.example.com".to_string(),
            path: "/item".to_string(),
            method: "GET".to_string(),
            kind: "boolean".to_string(),
            true_baseline: "len > 100".to_string(),
            recovered: "ok".to_string(),
            positions: Vec::new(),
            probe_count: 6,
            notes: Vec::new(),
            stream_id: Some(0),
            first_frame: Some(1),
        }];
        let rep = analyze_intel(&idx, &[], &[], &[], &[], &sqls, &[], &icmps);
        let ep1 = rep.endpoints.iter().find(|e| e.ip == "10.0.0.1").unwrap();
        assert_eq!(ep1.alerts.icmp_covert, 1);
        assert_eq!(ep1.alerts.sqli_blind, 1);
        let ep2 = rep.endpoints.iter().find(|e| e.ip == "10.0.0.2").unwrap();
        assert_eq!(ep2.alerts.sqli_blind, 1);
        let ep3 = rep.endpoints.iter().find(|e| e.ip == "10.0.0.3").unwrap();
        assert_eq!(ep3.alerts.icmp_covert, 1);

        let sl = build_storyline(
            "m10.pcap".to_string(),
            &idx,
            &rep,
            &[],
            &[],
            &[],
            &sqls,
            &[],
            &icmps,
            &[],
            &[],
        );
        let icmp_ev = sl
            .events
            .iter()
            .find(|e| e.source_module == "ctf.icmp")
            .unwrap();
        assert_eq!(icmp_ev.src_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(icmp_ev.frame_number, Some(1));
        assert_eq!(icmp_ev.ts_rel_ms, Some(5000));
        let sqli_ev = sl
            .events
            .iter()
            .find(|e| e.source_module == "ctf.sqli")
            .unwrap();
        assert_eq!(sqli_ev.stream_id, Some(0));
        assert_eq!(sqli_ev.src_ip.as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn m10_07_beacon_calibration_port_mismatch_infoleak_and_md_escape() {
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        let client = mk_ip(192, 168, 1, 10);
        // 5 periodic UDP broadcast packets -> must be ignored
        for i in 0..5 {
            let id = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 5_000_000,
                caplen: 80,
                origlen: 80,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::UDP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Udp,
                src_ip: client,
                dst_ip: mk_ip(192, 168, 1, 255),
                src_port: 54915,
                dst_port: 54915,
                packet_count: 1,
                bytes_a2b: 80,
                bytes_b2a: 0,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        // 5 periodic NTP UDP 123 packets -> downgraded to Low and not counted in endpoint risk score
        for i in 0..5 {
            let id = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 64_000_000,
                caplen: 90,
                origlen: 90,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::UDP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Udp,
                src_ip: client,
                dst_ip: mk_ip(129, 6, 15, 28),
                src_port: 49123,
                dst_port: 123,
                packet_count: 2,
                bytes_a2b: 90,
                bytes_b2a: 90,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        // HTTP stream where ephemeral src_port happens to be 8080, dst_port is 4444 -> must flag port mismatch
        let id = streams.len() as u32;
        packets.push(PacketRecord {
            file_offset: 0,
            ts_rel_us: 1_000_000,
            caplen: 120,
            origlen: 120,
            stream_id: id,
            proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
            link_type: 1,
        });
        streams.push(StreamSummary {
            id,
            proto_stream_ord: id,
            proto: TransportProto::Tcp,
            src_ip: client,
            dst_ip: mk_ip(203, 0, 113, 9),
            src_port: 8080,
            dst_port: 4444,
            packet_count: 2,
            bytes_a2b: 120,
            bytes_b2a: 120,
            first_pkt: id,
            last_pkt: id,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        });
        let idx = mk_empty_index(packets, streams);
        let rep = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert!(
            rep.beacons.iter().all(|b| !b.dst_ip.ends_with(".255")),
            "broadcast beacon must be excluded: {:?}",
            rep.beacons
        );
        let ntp = rep.beacons.iter().find(|b| b.dst_port == 123).unwrap();
        assert_eq!(ntp.severity, Severity::Low);
        assert!(ntp.note.is_some());
        let ep = rep
            .endpoints
            .iter()
            .find(|e| e.ip == "192.168.1.10")
            .unwrap();
        assert_eq!(ep.alerts.beacon, 0);
        assert_eq!(ep.alerts.port_mismatch, 1);

        // Reversed DNS replies (well-known src_port 53 -> 20 ephemeral dst_ports) must NOT
        // trigger DNS port mismatch or vertical port scan.
        let mut dns_pkts = Vec::new();
        let mut dns_streams = Vec::new();
        for p in 0..20u16 {
            let sid = p as u32;
            dns_pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (p as i64) * 100_000,
                caplen: 100,
                origlen: 100,
                stream_id: sid,
                proto_flags: proto::IPV4 | proto::UDP | proto::DNS,
                link_type: 1,
            });
            dns_streams.push(StreamSummary {
                id: sid,
                proto_stream_ord: sid,
                proto: TransportProto::Udp,
                src_ip: mk_ip(203, 0, 113, 53),
                dst_ip: mk_ip(192, 0, 2, 44),
                src_port: 53,
                dst_port: 40000 + p,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 0,
                first_pkt: sid,
                last_pkt: sid,
                truncated: false,
                app_proto: Some("DNS".to_string()),
            });
        }
        let dns_rep = analyze_intel(
            &mk_empty_index(dns_pkts, dns_streams),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert!(dns_rep.port_mismatches.is_empty());
        assert!(dns_rep.scans.is_empty());

        let wf = vec![WebFinding {
            stream_id: id,
            frame_number: Some(1),
            method: "GET".to_string(),
            path: "/.env|test\nline2".to_string(),
            status: Some(200),
            location: "path".to_string(),
            category: WebVulnCategory::InfoLeak,
            severity: Severity::Medium,
            rule: "env".to_string(),
            raw_excerpt: "SECRET".to_string(),
            decoded_excerpt: "x|y".to_string(),
            decode_chain: Vec::new(),
        }];
        let sl = build_storyline(
            "m10.pcap".to_string(),
            &idx,
            &rep,
            &wf,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(sl.events[0].stage, StorylineStage::Clue);
        let md = render_storyline_markdown(&sl);
        assert!(md.contains("\\|test line2"));
    }

    #[test]
    fn m10_07_scan_alerts_counted_beyond_cap() {
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        let dst = mk_ip(10, 8, 0, 1);
        for host_i in 0..130u16 {
            let src = mk_ip(10, 20, (host_i / 250) as u8, (host_i % 250 + 1) as u8);
            for p in 1..=15u16 {
                let id = streams.len() as u32;
                packets.push(PacketRecord {
                    file_offset: 0,
                    ts_rel_us: (p as i64) * 10_000,
                    caplen: 60,
                    origlen: 60,
                    stream_id: id,
                    proto_flags: proto::IPV4 | proto::TCP,
                    link_type: 1,
                });
                streams.push(StreamSummary {
                    id,
                    proto_stream_ord: id,
                    proto: TransportProto::Tcp,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 40000 + p,
                    dst_port: p,
                    packet_count: 1,
                    bytes_a2b: 60,
                    bytes_b2a: 0,
                    first_pkt: id,
                    last_pkt: id,
                    truncated: false,
                    app_proto: None,
                });
            }
        }
        let rep = analyze_intel(
            &mk_empty_index(packets, streams),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.total_scans, 130);
        assert!(rep.scans_truncated);
        assert_eq!(rep.scans.len(), MAX_SCAN_FINDINGS);
        let credited = rep.endpoints.iter().filter(|e| e.alerts.scan == 1).count();
        assert_eq!(credited, 130);
    }

    #[test]
    fn m11_01_real_pcap_passive_ftp_does_not_flag_vertical_scan() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        #[allow(clippy::too_many_arguments)]
        fn push_raw_tcp_pkt(
            pcap: &mut Vec<u8>,
            ts_sec: u32,
            src: [u8; 4],
            dst: [u8; 4],
            sport: u16,
            dport: u16,
            seq: u32,
            flags: u8,
            payload: &[u8],
        ) {
            let ip_len = 20 + 20 + payload.len();
            let mut pkt = Vec::with_capacity(ip_len);
            pkt.extend_from_slice(&[0x45, 0x00]);
            pkt.extend_from_slice(&(ip_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 6, 0x00, 0x00]);
            pkt.extend_from_slice(&src);
            pkt.extend_from_slice(&dst);
            pkt.extend_from_slice(&sport.to_be_bytes());
            pkt.extend_from_slice(&dport.to_be_bytes());
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            pkt.extend_from_slice(&[0x50, flags, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(payload);

            pcap.extend_from_slice(&ts_sec.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }

        // LINKTYPE_RAW (101) global PCAP header (little-endian)
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&101u32.to_le_bytes());

        let client = [10, 0, 0, 5];
        let server = [10, 0, 0, 20];
        // FTP control stream on port 21
        push_raw_tcp_pkt(
            &mut pcap,
            1,
            client,
            server,
            51000,
            21,
            1,
            0x18,
            b"USER anonymous\r\n",
        );
        push_raw_tcp_pkt(
            &mut pcap,
            1,
            server,
            client,
            21,
            51000,
            1,
            0x18,
            b"227 Entering Passive Mode (10,0,0,20,117,48)\r\n",
        );
        // 20 passive bulk data channels (app_proto = None in real reader)
        let bulk = vec![b'D'; 2000];
        for i in 0..20u16 {
            let dport = 30000 + i;
            let sport = 51001 + i;
            let ts = 2 + i as u32;
            push_raw_tcp_pkt(
                &mut pcap, ts, client, server, sport, dport, 1, 0x18, b"GETFIL",
            );
            push_raw_tcp_pkt(&mut pcap, ts, server, client, dport, sport, 1, 0x18, &bulk);
        }

        let path = std::env::temp_dir().join(format!(
            "fw_m11_ftp_{}_{}.pcap",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, &pcap).unwrap();
        let idx =
            crate::reader::index_capture(&path, &crate::model::ReassemblyConfig::default(), |_| {})
                .unwrap();
        let _ = std::fs::remove_file(&path);

        let rep = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert!(
            rep.scans.is_empty(),
            "real passive FTP pcap must not trigger vertical scan: {:?}",
            rep.scans
        );
        let c = rep.endpoints.iter().find(|e| e.ip == "10.0.0.5").unwrap();
        assert_eq!(c.alerts.scan, 0);
    }

    #[test]
    fn m11_04_storyline_summary_and_truncation_flags() {
        let idx = mk_empty_index(Vec::new(), Vec::new());
        let intel = IntelReport {
            total_beacons: 300,
            beacons_truncated: true,
            total_scans: 200,
            scans_truncated: true,
            ..Default::default()
        };
        let clues: Vec<ClueHit> = (0..65)
            .map(|i| ClueHit {
                kind: ClueKind::RegexHit,
                source: "http".to_string(),
                stream_id: Some(0),
                frame_number: Some(i + 1),
                matched: "m".to_string(),
                snippet: "s".to_string(),
            })
            .collect();
        let sl = build_storyline(
            "trunc.pcap".to_string(),
            &idx,
            &intel,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &clues,
        );
        assert!(sl.clues_truncated);
        assert_eq!(sl.total_clues, 65);
        assert!(sl.top_lists_truncated);
        assert!(sl.summary.contains("心跳周期 300 组"));
        assert!(sl.summary.contains("扫描 200 组"));
        let md = render_storyline_markdown(&sl);
        assert!(md.contains("线索共 65 条"));
        assert!(md.contains("TOP 15"));
    }

    #[test]
    fn m12_01_beacon_after_40k_noise_keys_is_still_detected() {
        let mut packets = Vec::with_capacity(40_005);
        let mut streams = Vec::with_capacity(40_005);
        // 40,000 single-sample distinct noise keys (above previous 32,768 cap)
        for i in 0..40_000u32 {
            let b2 = ((i >> 8) & 0xFF) as u8;
            let b3 = (i & 0xFF) as u8;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 1000,
                caplen: 100,
                origlen: 100,
                stream_id: i,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id: i,
                proto_stream_ord: i,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 100, b2, b3),
                dst_ip: mk_ip(198, 51, 100, 1),
                src_port: 40000,
                dst_port: 443,
                packet_count: 2,
                bytes_a2b: 200,
                bytes_b2a: 200,
                first_pkt: i,
                last_pkt: i,
                truncated: false,
                app_proto: None,
            });
        }
        // Periodic 5-sample C2 beacon placed AFTER all 40,000 noise keys
        let c2_src = mk_ip(10, 0, 0, 1);
        let c2_dst = mk_ip(10, 0, 0, 2);
        for k in 0..5u32 {
            let id = streams.len() as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: 100_000_000 + (k as i64) * 10_000_000,
                caplen: 120,
                origlen: 120,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Tcp,
                src_ip: c2_src,
                dst_ip: c2_dst,
                src_port: 50000 + k as u16,
                dst_port: 8443,
                packet_count: 2,
                bytes_a2b: 240,
                bytes_b2a: 120,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        let idx = mk_empty_index(packets, streams);
        let rep = analyze_intel(&idx, &[], &[], &[], &[], &[], &[], &[]);
        assert_eq!(rep.total_beacons, 1);
        assert_eq!(rep.beacons.len(), 1);
        assert_eq!(rep.beacons[0].src_ip, "10.0.0.1");
        assert_eq!(rep.beacons[0].dst_port, 8443);
        assert_eq!(rep.beacons[0].severity, Severity::High);
        assert!(!rep.beacon_keys_truncated);
        assert!(!rep.beacon_samples_truncated);
    }

    #[test]
    fn m12_03_endpoint_topk_is_bounded_and_deterministic() {
        let mut packets = Vec::with_capacity(600);
        let mut streams = Vec::with_capacity(600);
        let dst = mk_ip(198, 51, 100, 99);
        for i in 0..600u32 {
            let src = mk_ip(10, 50, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8);
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 10_000,
                caplen: 100,
                origlen: 100,
                stream_id: i,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id: i,
                proto_stream_ord: i,
                proto: TransportProto::Tcp,
                src_ip: src,
                dst_ip: dst,
                src_port: 40000,
                dst_port: 443,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 100,
                first_pkt: i,
                last_pkt: i,
                truncated: false,
                app_proto: None,
            });
        }
        let rep = analyze_intel(
            &mk_empty_index(packets, streams),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.total_endpoints, 601);
        assert!(rep.endpoints_truncated);
        assert_eq!(rep.endpoints.len(), MAX_ENDPOINT_ROWS);
        // Server has highest bytes, then client IPs sorted ascending on equal score/bytes.
        assert_eq!(rep.endpoints[0].ip, "198.51.100.99");
        assert_eq!(rep.endpoints[1].ip, "10.50.0.0");
    }

    #[test]
    fn m13_01_beacon_key_sample_truncation_and_prefilter_collision_safety() {
        // 1) Stream-level key truncation and sample truncation with small injected limits.
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        for key_idx in 0..3u32 {
            let dst = mk_ip(10, 0, 0, (key_idx + 10) as u8);
            for k in 0..6u32 {
                let id = streams.len() as u32;
                packets.push(PacketRecord {
                    file_offset: 0,
                    ts_rel_us: (k as i64) * 10_000_000,
                    caplen: 120,
                    origlen: 120,
                    stream_id: id,
                    proto_flags: proto::IPV4 | proto::TCP,
                    link_type: 1,
                });
                streams.push(StreamSummary {
                    id,
                    proto_stream_ord: id,
                    proto: TransportProto::Tcp,
                    src_ip: mk_ip(10, 0, 0, 1),
                    dst_ip: dst,
                    src_port: 40000 + id as u16,
                    dst_port: 8443,
                    packet_count: 2,
                    bytes_a2b: 200,
                    bytes_b2a: 100,
                    first_pkt: id,
                    last_pkt: id,
                    truncated: false,
                    app_proto: None,
                });
            }
        }
        let limits = IntelLimits {
            max_beacon_stream_keys: 2,
            max_beacon_samples_per_key: 5,
            max_packet_fallback_packets: 200_000,
            beacon_filter_len: 16,
            beacon_stream_min_samples: 4,
            beacon_packet_min_samples: 6,
            max_tracked_snis: 64,
            ..IntelLimits::DEFAULT
        };
        let rep = analyze_intel_with_limits(
            &mk_empty_index(packets, streams),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            &limits,
        );
        assert!(rep.beacon_keys_truncated);
        assert!(rep.beacon_samples_truncated);
        assert_eq!(rep.total_beacons, 2);

        // 2) Packet-level key truncation with 2 single-stream periodic flows and cap = 1.
        let mut pkts = Vec::new();
        let mut sts = Vec::new();
        for s_idx in 0..2u32 {
            let first = pkts.len() as u32;
            for k in 0..7u32 {
                pkts.push(PacketRecord {
                    file_offset: 0,
                    ts_rel_us: (k as i64) * 10_000_000,
                    caplen: 140,
                    origlen: 140,
                    stream_id: s_idx,
                    proto_flags: proto::IPV4 | proto::UDP,
                    link_type: 1,
                });
            }
            sts.push(StreamSummary {
                id: s_idx,
                proto_stream_ord: s_idx,
                proto: TransportProto::Udp,
                src_ip: mk_ip(10, 1, 0, 1),
                dst_ip: mk_ip(10, 1, 0, (s_idx + 2) as u8),
                src_port: 50000 + s_idx as u16,
                dst_port: 9000,
                packet_count: 7,
                bytes_a2b: 980,
                bytes_b2a: 0,
                first_pkt: first,
                last_pkt: pkts.len() as u32 - 1,
                truncated: false,
                app_proto: None,
            });
        }
        let pkt_idx = mk_empty_index(pkts, sts);
        let pkt_limits = IntelLimits {
            max_beacon_stream_keys: 1,
            max_beacon_samples_per_key: 16,
            max_packet_fallback_packets: 1000,
            beacon_filter_len: 16,
            beacon_stream_min_samples: 4,
            beacon_packet_min_samples: 6,
            max_tracked_snis: 64,
            ..IntelLimits::DEFAULT
        };
        let pkt_rep = analyze_intel_with_limits(
            &pkt_idx,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            &pkt_limits,
        );
        assert!(pkt_rep.beacon_keys_truncated);
        assert_eq!(pkt_rep.total_beacons, 1);

        // 3) Pre-filter collisions (tiny filter_len = 2) must not cause false-positive beacons.
        let mut col_pkts = Vec::new();
        let mut col_sts = Vec::new();
        for i in 0..20u32 {
            col_pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 10_000_000,
                caplen: 100,
                origlen: 100,
                stream_id: i,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            col_sts.push(StreamSummary {
                id: i,
                proto_stream_ord: i,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 2, 0, (i + 1) as u8),
                dst_ip: mk_ip(198, 51, 100, 1),
                src_port: 40000,
                dst_port: 8443,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 100,
                first_pkt: i,
                last_pkt: i,
                truncated: false,
                app_proto: None,
            });
        }
        let col_limits = IntelLimits {
            beacon_filter_len: 2,
            ..IntelLimits::DEFAULT
        };
        let col_rep = analyze_intel_with_limits(
            &mk_empty_index(col_pkts, col_sts),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            &col_limits,
        );
        assert_eq!(col_rep.total_beacons, 0);
    }

    #[test]
    fn m13_02_storyline_carries_degradation_flags_and_markdown_notice() {
        let idx = mk_empty_index(vec![], vec![]);
        let intel = IntelReport {
            packet_fallback_skipped: true,
            beacon_samples_truncated: true,
            beacon_keys_truncated: true,
            sni_truncated: true,
            ..IntelReport::default()
        };
        let sl = build_storyline(
            "test.pcap".to_string(),
            &idx,
            &intel,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert!(sl.packet_fallback_skipped);
        assert!(sl.beacon_samples_truncated);
        assert!(sl.beacon_keys_truncated);
        assert!(sl.sni_truncated);
        assert!(sl.summary.contains("降级"));
        let md = render_storyline_markdown(&sl);
        assert!(md.contains("降级提示"));
        assert!(md.contains(&MAX_BEACON_STREAM_KEYS.to_string()));
        assert!(md.contains(&MAX_BEACON_SAMPLES_PER_KEY.to_string()));
        assert!(md.contains(&MAX_PACKET_FALLBACK_PACKETS.to_string()));
        assert!(md.contains(&MAX_TRACKED_SNIS.to_string()));
    }

    #[test]
    fn m13_03_sni_counts_is_bounded_and_sets_truncated_flag() {
        let mut pkts = Vec::new();
        let mut sts = Vec::new();
        let mut meta = std::collections::HashMap::new();
        for i in 0..5u32 {
            pkts.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: (i as i64) * 1000,
                caplen: 100,
                origlen: 100,
                stream_id: i,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            });
            sts.push(StreamSummary {
                id: i,
                proto_stream_ord: i,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 3, 0, 1),
                dst_ip: mk_ip(198, 51, 100, 10),
                src_port: 40000 + i as u16,
                dst_port: 443,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 100,
                first_pkt: i,
                last_pkt: i,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            });
            meta.insert(
                i,
                PacketMeta {
                    tls_sni: Some(format!("host-{i}.xyz")),
                    ..PacketMeta::default()
                },
            );
        }
        let mut idx = mk_empty_index(pkts, sts);
        idx.meta = meta;
        let limits = IntelLimits {
            max_tracked_snis: 3,
            ..IntelLimits::DEFAULT
        };
        let rep = analyze_intel_with_limits(&idx, &[], &[], &[], &[], &[], &[], &[], None, &limits);
        assert!(rep.sni_truncated);
        assert_eq!(rep.total_rare_snis, 3);
    }

    #[test]
    fn storyline_attaches_attack_mappings_for_real_detections() {
        let idx = mk_empty_index(
            vec![PacketRecord {
                file_offset: 0,
                ts_rel_us: 1_000_000,
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
                link_type: 1,
            }],
            vec![StreamSummary {
                id: 0,
                proto_stream_ord: 0,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 0, 0, 1),
                dst_ip: mk_ip(10, 0, 0, 2),
                src_port: 50000,
                dst_port: 80,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 100,
                first_pkt: 0,
                last_pkt: 0,
                truncated: false,
                app_proto: Some("HTTP".to_string()),
            }],
        );
        let intel = IntelReport {
            scans: vec![ScanFinding {
                src_ip: "10.0.0.1".to_string(),
                kind: "垂直端口扫描".to_string(),
                target: "10.0.0.2".to_string(),
                distinct_count: 35,
                sample_stream_id: 0,
                first_frame: 1,
                severity: Severity::High,
            }],
            beacons: vec![BeaconCandidate {
                src_ip: "10.0.0.1".to_string(),
                dst_ip: "198.51.100.5".to_string(),
                dst_port: 443,
                proto: "Tcp".to_string(),
                sample_count: 6,
                span_ms: 60_000,
                median_interval_ms: 10_000.0,
                mean_interval_ms: 10_000.0,
                madm_ms: 100.0,
                jitter_ratio: 0.01,
                size_cv: 0.05,
                bucket: BeaconBucket::Medium,
                score: 0.9,
                severity: Severity::High,
                source: "stream".to_string(),
                sample_stream_id: 0,
                first_frame: 1,
                note: None,
                pulses: Vec::new(),
            }],
            ..IntelReport::default()
        };
        let web = vec![WebFinding {
            stream_id: 0,
            frame_number: Some(1),
            method: "GET".to_string(),
            path: "/item?id=1 UNION SELECT 1".to_string(),
            status: Some(200),
            location: "query".to_string(),
            category: WebVulnCategory::Sqli,
            severity: Severity::High,
            rule: "SQLi UNION SELECT".to_string(),
            raw_excerpt: String::new(),
            decoded_excerpt: String::new(),
            decode_chain: Vec::new(),
        }];
        let ws = vec![WebshellFinding {
            stream_id: 0,
            frame_number: Some(1),
            host: "10.0.0.2".to_string(),
            method: "POST".to_string(),
            path: "/s.php".to_string(),
            status: Some(200),
            family: WebshellFamily::Behinder,
            variant: "Behinder v3".to_string(),
            confidence: WebshellConfidence::High,
            cipher: "AES-128-ECB".to_string(),
            matched_key: None,
            indicators: Vec::new(),
            request_preview: String::new(),
            response_preview: String::new(),
            decrypted_request: None,
            decrypted_response: None,
            entropy_req: 7.5,
            entropy_resp: 7.1,
            truncated: false,
        }];
        let tunnels = vec![TunnelFinding {
            stream_id: 0,
            frame_number: Some(1),
            endpoint: "10.0.0.1:50000 -> 10.0.0.2:80".to_string(),
            kind: crate::webshell::TunnelKind::Suo5,
            confidence: WebshellConfidence::High,
            indicators: vec!["suo5 marker".to_string()],
            sample_preview: String::new(),
        }];
        let dns = vec![DnsCovertChannel {
            base_domain: "exfil.example.test".to_string(),
            query_count: 5,
            unique_labels: 5,
            avg_entropy: 3.5,
            encoding_guess: "hex".to_string(),
            raw_concat: "666c6167".to_string(),
            decoded_preview: "flag".to_string(),
            detected_mime: None,
            first_frame: Some(1),
            alt_candidates: Vec::new(),
            payload_truncated: false,
            raw_bytes: b"flag".to_vec(),
        }];
        let sl = build_storyline(
            "attack.pcap".to_string(),
            &idx,
            &intel,
            &web,
            &ws,
            &tunnels,
            &[],
            &dns,
            &[],
            &[],
            &[],
        );
        let has_tech = |tid: &str| {
            sl.events
                .iter()
                .any(|e| e.attack_mappings.iter().any(|m| m.technique_id == tid))
        };
        assert!(has_tech("T1046"), "missing T1046 for scan");
        assert!(has_tech("T1190"), "missing T1190 for SQLi");
        assert!(has_tech("T1505.003"), "missing T1505.003 for webshell");
        assert!(has_tech("T1071.001"), "missing T1071.001 for beacon/tunnel");
        assert!(has_tech("T1048"), "missing T1048 for DNS covert");

        let md = render_storyline_markdown(&sl);
        assert!(md.contains("TA0007/T1046"));
        assert!(md.contains("TA0001/T1190"));
        assert!(md.contains("TA0003/T1505.003"));
        assert!(md.contains("TA0011/T1071.001"));
        assert!(md.contains("TA0010/T1048"));

        // Backward compatibility: older JSON without `attack_mappings` still deserializes.
        let mut val = serde_json::to_value(&sl.events[0]).unwrap();
        val.as_object_mut().unwrap().remove("attack_mappings");
        let parsed: StorylineEvent = serde_json::from_value(val).unwrap();
        assert!(parsed.attack_mappings.is_empty());
    }

    #[test]
    fn extend_storyline_with_m4_maps_attack_techniques() {
        use crate::auth_lateral::{AuthGroup, AuthLateralReport, LateralMovementHint};
        use crate::lan_anomaly::{
            ArpAnomalyEntry, DhcpServerEntry, IcmpRedirectEntry, LanAnomalyReport,
        };

        let mut sl = StorylineReport {
            file: "m4.pcap".to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: "基础摘要。".to_string(),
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
            groups: vec![AuthGroup {
                src_ip: "10.0.0.2".to_string(),
                dst_ip: "10.0.0.10".to_string(),
                dst_port: 21,
                protocol: "FTP".to_string(),
                username: "admin".to_string(),
                attempts: 6,
                successes: 1,
                failures: 5,
                is_bruteforce: true,
                compromised_suspected: true,
                first_frame: 1,
                last_frame: 6,
            }],
            lateral_hints: vec![LateralMovementHint {
                src_ip: "10.0.0.2".to_string(),
                distinct_target_count: 3,
                targets: vec![
                    "10.0.0.10".to_string(),
                    "10.0.0.11".to_string(),
                    "10.0.0.12".to_string(),
                ],
                ports: vec![22, 445],
                first_frame: 7,
                last_frame: 12,
                targets_truncated: false,
            }],
            ..Default::default()
        };
        let lan = LanAnomalyReport {
            arp_anomalies: vec![ArpAnomalyEntry {
                ip: "10.0.0.1".to_string(),
                macs: vec![
                    "02:00:00:00:00:01".to_string(),
                    "02:00:00:00:00:02".to_string(),
                ],
                mac_changes: 1,
                gratuitous_count: 0,
                is_gateway_hint: true,
                is_spoof_suspected: true,
                first_frame: 2,
                last_frame: 3,
            }],
            dhcp_servers: vec![
                DhcpServerEntry {
                    server_ip: "10.0.0.1".to_string(),
                    server_mac: "02:00:00:00:00:01".to_string(),
                    offer_count: 1,
                    ack_count: 1,
                    router_ips: vec!["10.0.0.1".to_string()],
                    dns_ips: Vec::new(),
                    first_frame: 4,
                    last_frame: 4,
                },
                DhcpServerEntry {
                    server_ip: "10.0.0.250".to_string(),
                    server_mac: "02:00:00:00:00:ff".to_string(),
                    offer_count: 1,
                    ack_count: 0,
                    router_ips: vec!["10.0.0.250".to_string()],
                    dns_ips: Vec::new(),
                    first_frame: 5,
                    last_frame: 5,
                },
            ],
            rogue_dhcp_suspected: true,
            icmp_redirects: vec![IcmpRedirectEntry {
                src_ip: "10.0.0.250".to_string(),
                dst_ip: "10.0.0.5".to_string(),
                gateway_ip: "10.0.0.251".to_string(),
                code: 1,
                inner_dst_ip: Some("93.184.216.34".to_string()),
                count: 2,
                first_frame: 8,
                last_frame: 9,
            }],
            ..Default::default()
        };

        extend_storyline_with_m4(&mut sl, &auth, &lan);
        let has_tech = |tid: &str| {
            sl.events
                .iter()
                .any(|e| e.attack_mappings.iter().any(|m| m.technique_id == tid))
        };
        assert!(has_tech("T1110"), "missing T1110");
        assert!(has_tech("T1021"), "missing T1021");
        assert!(has_tech("T1078"), "missing T1078");
        assert!(has_tech("T1557.002"), "missing T1557.002");
        assert!(has_tech("T1557"), "missing T1557");
        let t1078 = sl
            .events
            .iter()
            .flat_map(|e| e.attack_mappings.iter())
            .find(|m| m.technique_id == "T1078")
            .expect("T1078 mapping");
        assert_eq!(t1078.tactic_id, "TA0001");
        assert_eq!(sl.total_events, 5);
        assert!(sl.summary.contains("M4"));

        // Verify pre-existing truncated total_events is preserved (N-10)
        let mut trunc_sl = sl.clone();
        trunc_sl.events = (0..MAX_STORYLINE_EVENTS)
            .map(|i| StorylineEvent {
                id: i + 1,
                stage: StorylineStage::InitialAccess,
                severity: Severity::Low,
                title: "ev".to_string(),
                detail: String::new(),
                src_ip: None,
                dst_ip: None,
                stream_id: None,
                frame_number: Some(1),
                ts_rel_ms: None,
                source_module: "test".to_string(),
                attack_mappings: Vec::new(),
            })
            .collect();
        trunc_sl.total_events = MAX_STORYLINE_EVENTS + 42;
        trunc_sl.truncated = true;
        extend_storyline_with_m4(&mut trunc_sl, &auth, &lan);
        assert_eq!(trunc_sl.total_events, MAX_STORYLINE_EVENTS + 47);
        assert_eq!(trunc_sl.events.len(), MAX_STORYLINE_EVENTS);
        assert!(trunc_sl.truncated);
    }

    #[test]
    fn extend_storyline_with_ics_iov_maps_attack_and_redacts() {
        use crate::evidence::{Redactor, redact_storyline_report};
        use crate::ics::{IcsAnomaly, IcsProtocol, IcsReport};
        use crate::iov::{IovAnomaly, IovProtocol, IovReport};
        use std::path::Path;

        let index = mk_empty_index(Vec::new(), Vec::new());
        let mut sl = StorylineReport {
            file: "ics_iov.pcap".to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: "基础摘要。".to_string(),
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
        let ics = IcsReport {
            total_anomalies: 1,
            anomalies: vec![IcsAnomaly {
                protocol: IcsProtocol::ModbusTcp,
                severity: Severity::Critical,
                rule_id: "ICS-MODBUS-BROADCAST-WRITE".to_string(),
                title: "Modbus 广播写操作".to_string(),
                detail: "Modbus 写操作 10.20.30.40 -> 10.20.30.50".to_string(),
                src_ip: "10.20.30.40".to_string(),
                dst_ip: "10.20.30.50".to_string(),
                dst_port: 502,
                frame_number: 1,
                stream_id: None,
                count: 1,
                attack_tactic: "Impair Process Control".to_string(),
                attack_technique: "T0855".to_string(),
            }],
            ..Default::default()
        };
        let iov = IovReport {
            total_anomalies: 1,
            anomalies: vec![IovAnomaly {
                protocol: IovProtocol::Uds,
                severity: Severity::High,
                rule_id: "IOV-UDS-SECACCESS-BRUTE".to_string(),
                title: "UDS 0x27 SecurityAccess 爆破".to_string(),
                detail: "通道 10.20.30.99 出现 4 次 0x27 请求".to_string(),
                source: "10.20.30.99:40000".to_string(),
                target: "10.20.30.60:13400".to_string(),
                frame_number: 2,
                stream_id: None,
                count: 4,
                attack_tactic: "Credential Access".to_string(),
                attack_technique: "T0859".to_string(),
            }],
            ..Default::default()
        };

        extend_storyline_with_ics_iov(&mut sl, &index, Some(&ics), Some(&iov));
        assert_eq!(sl.events.len(), 2);
        assert_eq!(sl.total_events, 2);
        assert!(sl.summary.contains("ICS/IoV"));
        let ics_ev = sl
            .events
            .iter()
            .find(|e| e.source_module == "ics")
            .expect("ICS event");
        assert_eq!(ics_ev.stage, StorylineStage::Execution);
        assert_eq!(ics_ev.severity, Severity::Critical);
        assert_eq!(ics_ev.attack_mappings[0].tactic_id, "TA0106");
        assert_eq!(ics_ev.attack_mappings[0].technique_id, "T0855");
        assert!(
            ics_ev.attack_mappings[0]
                .tactic
                .contains("Impair Process Control")
        );
        let iov_ev = sl
            .events
            .iter()
            .find(|e| e.source_module == "iov")
            .expect("IoV event");
        assert_eq!(iov_ev.stage, StorylineStage::Persistence);
        assert_eq!(iov_ev.attack_mappings[0].tactic_id, "TA0110");
        assert_eq!(iov_ev.attack_mappings[0].technique_id, "T0859");
        assert!(iov_ev.attack_mappings[0].tactic.contains("Persistence"));

        let json_before = serde_json::to_string(&sl).unwrap();
        assert!(json_before.contains("10.20.30.40"));
        assert!(json_before.contains("10.20.30.99"));

        let mut redactor = Redactor::new();
        redact_storyline_report(
            &mut sl,
            Path::new("ics_iov.pcap"),
            None,
            None,
            &mut redactor,
        );
        let json_after = serde_json::to_string(&sl).unwrap();
        for raw_ip in ["10.20.30.40", "10.20.30.50", "10.20.30.99", "10.20.30.60"] {
            assert!(
                !json_after.contains(raw_ip),
                "redacted storyline leaked {raw_ip}"
            );
        }
        assert!(json_after.contains("IPv4-"));
    }

    #[test]
    fn accumulator_caps_bound_maps_and_report_degradation() {
        let mut packets = Vec::new();
        let mut streams = Vec::new();
        for i in 0..24u8 {
            let id = i as u32;
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: i as i64 * 1_000,
                caplen: 100,
                origlen: 100,
                stream_id: id,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            });
            streams.push(StreamSummary {
                id,
                proto_stream_ord: id,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 0, 0, i + 1),
                dst_ip: mk_ip(192, 168, 1, 1),
                src_port: 40000 + i as u16,
                dst_port: 1000 + i as u16,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 100,
                first_pkt: id,
                last_pkt: id,
                truncated: false,
                app_proto: None,
            });
        }
        let limits = IntelLimits {
            max_intel_endpoints: 4,
            max_scan_trackers: 2,
            max_tracker_items: 3,
            ..IntelLimits::DEFAULT
        };
        let rep = analyze_intel_with_limits(
            &mk_empty_index(packets, streams),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            &limits,
        );
        assert!(rep.endpoint_accumulator_truncated);
        assert!(rep.stream_tracker_truncated);
        assert!(rep.scan_accumulator_truncated);
        assert!(rep.tracker_items_truncated);
        assert!(
            rep.endpoints.len() <= 4,
            "endpoints={}",
            rep.endpoints.len()
        );
        assert!(rep.endpoints.iter().all(|e| e.unique_peers <= 3));
        let notes = rep.degradation_notes().join("\n");
        assert!(notes.contains(&MAX_INTEL_ENDPOINTS.to_string()));
        assert!(notes.contains(&MAX_SCAN_TRACKERS.to_string()));
        assert!(notes.contains(&MAX_TRACKER_ITEMS.to_string()));
    }

    #[test]
    fn intel_cancellation_returns_empty_report_immediately() {
        let cancel = AtomicBool::new(true);
        let idx = mk_empty_index(vec![], vec![]);
        let rep = analyze_intel_cancellable(&idx, &[], &[], &[], &[], &[], &[], &[], Some(&cancel));
        assert!(rep.endpoints.is_empty());
        assert!(rep.scans.is_empty());
        assert!(rep.degradation_notes().is_empty());
    }
}
