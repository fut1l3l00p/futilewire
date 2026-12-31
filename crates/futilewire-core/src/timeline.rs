//! Bounded timeline histogram aggregation and time-window filtering helpers.

use serde::{Deserialize, Serialize};

use crate::model::CaptureIndex;

/// Minimum allowed bucket count in [`build_timeline_histogram`].
pub const MIN_TIMELINE_BUCKETS: usize = 1;
/// Maximum allowed bucket count in [`build_timeline_histogram`].
pub const MAX_TIMELINE_BUCKETS: usize = 240;

/// Inclusive microsecond timestamp window (`start_ts_us <= end_ts_us`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeWindow {
    pub start_ts_us: i64,
    pub end_ts_us: i64,
}

impl TimeWindow {
    /// Construct a normalized inclusive window with `start_ts_us <= end_ts_us`.
    pub fn normalized(a: i64, b: i64) -> Self {
        if a <= b {
            Self {
                start_ts_us: a,
                end_ts_us: b,
            }
        } else {
            Self {
                start_ts_us: b,
                end_ts_us: a,
            }
        }
    }

    /// Return whether an absolute timestamp in microseconds falls within `[start, end]`.
    #[inline]
    pub fn contains(&self, ts_us: i64) -> bool {
        ts_us >= self.start_ts_us && ts_us <= self.end_ts_us
    }

    /// Return whether an inclusive interval `[a, b]` overlaps this window.
    #[inline]
    pub fn overlaps(&self, a: i64, b: i64) -> bool {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        hi >= self.start_ts_us && lo <= self.end_ts_us
    }

    /// Window duration in microseconds (saturating).
    #[inline]
    pub fn span_us(&self) -> u64 {
        let diff = (self.end_ts_us as i128).saturating_sub(self.start_ts_us as i128);
        diff.max(0).min(u64::MAX as i128) as u64
    }
}

/// One aggregated bucket inside a [`TimelineHistogram`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineBucket {
    pub start_ts_us: i64,
    pub end_ts_us: i64,
    pub packet_count: u64,
    pub total_bytes: u64,
    pub alert_count: u64,
    pub high_alert_count: u64,
}

/// Bounded packet/byte/alert histogram over a capture's timestamp range.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineHistogram {
    pub min_ts_us: i64,
    pub max_ts_us: i64,
    /// Nominal average bucket width in microseconds (`ceil((span + 1) / bucket_count)`,
    /// clamped to at least 1). Exact bucket bounds are stored in each
    /// [`TimelineBucket::start_ts_us`] / `end_ts_us` and may differ by 1 us due to
    /// integer partitioning; this field is descriptive metadata only and is not
    /// used for bucket lookup (see [`TimelineHistogram::bucket_index_for_ts`]).
    pub bucket_width_us: i64,
    pub buckets: Vec<TimelineBucket>,
    pub max_packet_count: u64,
    pub max_total_bytes: u64,
    pub max_alert_count: u64,
    pub total_packets: u64,
    pub total_alerts: u64,
}

impl TimelineHistogram {
    /// Return whether the histogram contains no buckets.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Overflow-safe bucket index lookup using `i128` arithmetic.
    pub fn bucket_index_for_ts(&self, ts_us: i64) -> usize {
        if self.buckets.len() <= 1 {
            return 0;
        }
        let n = self.buckets.len() as i128;
        let min = self.min_ts_us as i128;
        let max = self.max_ts_us as i128;
        let span = max - min;
        if span <= 0 {
            return 0;
        }
        let rel = (ts_us as i128).clamp(min, max) - min;
        // denom = span + 1 guarantees rel == span maps strictly to n - 1.
        let denom = span + 1;
        let idx = rel.saturating_mul(n) / denom;
        idx.clamp(0, n - 1) as usize
    }

    /// Convert a normalized chart fraction range `[a, b]` in `0.0..=1.0` to a [`TimeWindow`].
    pub fn window_from_fracs(&self, a: f32, b: f32) -> Option<TimeWindow> {
        if self.buckets.is_empty() || !a.is_finite() || !b.is_finite() {
            return None;
        }
        let lo = a.min(b).clamp(0.0, 1.0) as f64;
        let hi = a.max(b).clamp(0.0, 1.0) as f64;
        let min = self.min_ts_us as i128;
        let max = self.max_ts_us as i128;
        let span = (max - min).max(0) as f64;
        let start = min.saturating_add((span * lo).round() as i128);
        let end = min.saturating_add((span * hi).round() as i128);
        Some(TimeWindow::normalized(
            start.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            end.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
        ))
    }
}

/// Format an absolute timestamp relative to `base_ts_us` as e.g. `+1.234s` or `-0.050s`.
///
/// Uses integer microsecond arithmetic rounded to the nearest millisecond. Values
/// whose rounded magnitude is zero always render with a `+` sign, avoiding `-0.000s`.
pub fn format_relative_ts_us(ts_us: i64, base_ts_us: i64) -> String {
    let diff = (ts_us as i128) - (base_ts_us as i128);
    let abs_us = (if diff < 0 { -diff } else { diff }) as u128;
    // Round to nearest millisecond, carrying into seconds.
    let total_ms = (abs_us + 500) / 1_000;
    let secs = total_ms / 1_000;
    let millis = total_ms % 1_000;
    let sign = if diff < 0 && total_ms > 0 { '-' } else { '+' };
    format!("{sign}{secs}.{millis:03}s")
}

/// Build an overflow-safe, bounded timeline histogram from packet timestamps and alerts.
///
/// Each alert entry is `(abs_timestamp_us, is_high_severity)`.
/// `bucket_count` is clamped to `1..=240`. Empty captures yield an empty histogram.
/// Out-of-order timestamps and `min_ts == max_ts` are handled safely.
pub fn build_timeline_histogram(
    index: &CaptureIndex,
    alerts: &[(i64, bool)],
    bucket_count: usize,
) -> TimelineHistogram {
    let clamped_n = bucket_count.clamp(MIN_TIMELINE_BUCKETS, MAX_TIMELINE_BUCKETS);

    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;
    let mut ts_packets = 0u64;

    for (i, rec) in index.packets.iter().enumerate() {
        if !index.packet_has_timestamp(i) {
            continue;
        }
        let abs_ts = index.base_ts_us.saturating_add(rec.ts_rel_us);
        min_ts = Some(min_ts.map_or(abs_ts, |v| v.min(abs_ts)));
        max_ts = Some(max_ts.map_or(abs_ts, |v| v.max(abs_ts)));
        ts_packets = ts_packets.saturating_add(1);
    }

    for &(alert_ts, _) in alerts {
        min_ts = Some(min_ts.map_or(alert_ts, |v| v.min(alert_ts)));
        max_ts = Some(max_ts.map_or(alert_ts, |v| v.max(alert_ts)));
    }

    let (Some(min_ts_us), Some(max_ts_us)) = (min_ts, max_ts) else {
        return TimelineHistogram::default();
    };
    if ts_packets == 0 && alerts.is_empty() {
        return TimelineHistogram::default();
    }

    let span = (max_ts_us as i128) - (min_ts_us as i128);
    let actual_n = if span <= 0 { 1 } else { clamped_n };
    let n_i128 = actual_n as i128;
    let denom = span.saturating_add(1).max(1);
    // Nominal width kept for callers that display an approximate bucket scale;
    // bucket assignment itself uses exact ceil-partitioned boundaries below.
    let bucket_width_us = ((denom + n_i128 - 1) / n_i128).max(1).min(i64::MAX as i128) as i64;

    let min_i128 = min_ts_us as i128;
    let mut buckets = Vec::with_capacity(actual_n);
    // Use ceiling division for bucket starts so that `rel * n / denom == i`
    // holds iff `rel in [ceil(i * denom / n), ceil((i + 1) * denom / n) - 1]`.
    let ceil_div = |num: i128, den: i128| -> i128 { (num + den - 1) / den };
    for i in 0..actual_n {
        let ii = i as i128;
        let b_start = min_i128 + ceil_div(ii.saturating_mul(denom), n_i128);
        let b_end = if i + 1 == actual_n {
            max_ts_us as i128
        } else {
            let next_start = min_i128 + ceil_div((ii + 1).saturating_mul(denom), n_i128);
            (next_start - 1).max(b_start)
        };
        buckets.push(TimelineBucket {
            start_ts_us: b_start.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            end_ts_us: b_end.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            packet_count: 0,
            total_bytes: 0,
            alert_count: 0,
            high_alert_count: 0,
        });
    }

    let mut hist = TimelineHistogram {
        min_ts_us,
        max_ts_us,
        bucket_width_us,
        buckets,
        max_packet_count: 0,
        max_total_bytes: 0,
        max_alert_count: 0,
        total_packets: 0,
        total_alerts: 0,
    };

    for (i, rec) in index.packets.iter().enumerate() {
        if !index.packet_has_timestamp(i) {
            continue;
        }
        let abs_ts = index.base_ts_us.saturating_add(rec.ts_rel_us);
        let bidx = hist.bucket_index_for_ts(abs_ts);
        let bucket = &mut hist.buckets[bidx];
        bucket.packet_count = bucket.packet_count.saturating_add(1);
        bucket.total_bytes = bucket.total_bytes.saturating_add(rec.origlen as u64);
        hist.total_packets = hist.total_packets.saturating_add(1);
    }

    for &(alert_ts, is_high) in alerts {
        let bidx = hist.bucket_index_for_ts(alert_ts);
        let bucket = &mut hist.buckets[bidx];
        bucket.alert_count = bucket.alert_count.saturating_add(1);
        if is_high {
            bucket.high_alert_count = bucket.high_alert_count.saturating_add(1);
        }
        hist.total_alerts = hist.total_alerts.saturating_add(1);
    }

    for b in &hist.buckets {
        hist.max_packet_count = hist.max_packet_count.max(b.packet_count);
        hist.max_total_bytes = hist.max_total_bytes.max(b.total_bytes);
        hist.max_alert_count = hist.max_alert_count.max(b.alert_count);
    }

    hist
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{CaptureFormat, CaptureStats, NO_STREAM, PacketRecord};

    fn make_index(base_ts_us: i64, pkts: &[(i64, u32, bool)]) -> CaptureIndex {
        let mut packets = Vec::with_capacity(pkts.len());
        let mut ts_missing = vec![0u8; pkts.len().div_ceil(8)];
        for (i, &(rel_us, origlen, has_ts)) in pkts.iter().enumerate() {
            packets.push(PacketRecord {
                file_offset: 0,
                ts_rel_us: rel_us,
                caplen: origlen,
                origlen,
                stream_id: NO_STREAM,
                proto_flags: 0,
                link_type: 1,
            });
            if !has_ts {
                ts_missing[i >> 3] |= 1 << (i & 7);
            }
        }
        CaptureIndex {
            path: PathBuf::from("synthetic.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us,
            packets,
            dir_b2a: Vec::new(),
            streams: Vec::new(),
            meta: std::collections::HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            stream_packets: Vec::new(),
            ts_missing,
            reassembled_frags: std::collections::HashMap::new(),
            non_stream_endpoints: std::collections::HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 1024 * 1024,
            capture_identity: None,
        }
    }

    #[test]
    fn empty_capture_returns_empty_histogram() {
        let idx = make_index(0, &[]);
        let h = build_timeline_histogram(&idx, &[], 60);
        assert!(h.is_empty());
        assert_eq!(h.total_packets, 0);
        assert_eq!(h.total_alerts, 0);
    }

    #[test]
    fn single_timestamp_and_bucket_clamping() {
        let idx = make_index(1_000_000, &[(0, 100, true), (0, 200, true)]);
        let h = build_timeline_histogram(&idx, &[(1_000_000, true)], 999);
        assert_eq!(h.buckets.len(), 1);
        assert_eq!(h.buckets[0].packet_count, 2);
        assert_eq!(h.buckets[0].total_bytes, 300);
        assert_eq!(h.buckets[0].alert_count, 1);
        assert_eq!(h.buckets[0].high_alert_count, 1);
        assert_eq!(h.total_packets, 2);
        assert_eq!(h.total_alerts, 1);
    }

    #[test]
    fn out_of_order_and_extreme_i64_no_overflow() {
        let idx = make_index(
            0,
            &[
                (10_000_000, 64, true),
                (0, 128, true),
                (5_000_000, 256, true),
                (99, 500, false),
            ],
        );
        let h = build_timeline_histogram(&idx, &[(5_000_000, false), (10_000_000, true)], 10);
        assert_eq!(h.buckets.len(), 10);
        assert_eq!(h.min_ts_us, 0);
        assert_eq!(h.max_ts_us, 10_000_000);
        assert_eq!(h.total_packets, 3);
        assert_eq!(h.total_alerts, 2);
        assert_eq!(h.buckets[0].packet_count, 1);
        assert_eq!(h.buckets[9].packet_count, 1);
        assert_eq!(h.buckets[9].high_alert_count, 1);

        // Extreme i64 range must not overflow.
        let extreme = make_index(0, &[(i64::MIN / 2, 10, true), (i64::MAX / 2, 20, true)]);
        let he = build_timeline_histogram(&extreme, &[(0, true)], 240);
        assert_eq!(he.buckets.len(), 240);
        assert_eq!(he.total_packets, 2);
        assert_eq!(he.total_alerts, 1);
    }

    #[test]
    fn time_window_helpers() {
        let w = TimeWindow::normalized(500, 100);
        assert_eq!(w.start_ts_us, 100);
        assert_eq!(w.end_ts_us, 500);
        assert!(w.contains(100));
        assert!(w.contains(300));
        assert!(w.contains(500));
        assert!(!w.contains(99));
        assert!(!w.contains(501));
        assert!(w.overlaps(0, 100));
        assert!(!w.overlaps(501, 600));
        assert_eq!(w.span_us(), 400);
    }

    #[test]
    fn window_from_fracs_nan_guard_and_large_unix_precision() {
        let base = 1_700_000_000_000_001i64;
        let idx = make_index(base, &[(0, 64, true), (10, 64, true)]);
        let h = build_timeline_histogram(&idx, &[], 10);

        assert!(h.window_from_fracs(f32::NAN, 0.5).is_none());
        assert!(h.window_from_fracs(0.0, f32::NAN).is_none());
        assert!(h.window_from_fracs(f32::INFINITY, 1.0).is_none());
        assert!(h.window_from_fracs(0.0, f32::NEG_INFINITY).is_none());

        let w0 = h.window_from_fracs(0.0, 0.0).unwrap();
        assert_eq!(w0.start_ts_us, base);
        assert_eq!(w0.end_ts_us, base);

        let w1 = h.window_from_fracs(0.5, 1.0).unwrap();
        assert_eq!(w1.start_ts_us, base + 5);
        assert_eq!(w1.end_ts_us, base + 10);
    }
}
