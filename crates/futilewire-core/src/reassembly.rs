//! Bounded IPv4 fragment reassembly and TCP bidirectional stream assembly.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use crate::model::{ReassemblyConfig, StreamSegment};

/// Key identifying an IPv4 fragment group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub id: u16,
    pub proto: u8,
}

impl FragmentKey {
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, id: u16, proto: u8) -> Self {
        Self {
            src,
            dst,
            id,
            proto,
        }
    }
}

/// Result of feeding one IPv4 fragment into [`IpFragmentReassembler`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FragmentOutcome {
    /// More fragments are required before a complete datagram is available.
    Pending,
    /// A complete IPv4 payload was reassembled.
    Complete(Vec<u8>),
    /// The fragment group exceeded a bound or timed out and was discarded.
    Dropped,
}

/// Hard upper bound on concurrently buffered IPv4 fragment groups.
pub const MAX_ACTIVE_FRAGMENTS: usize = 4096;

const EXPIRE_EVERY_PUSHES: u64 = 256;

#[derive(Clone, Debug)]
struct FragmentEntry {
    fragments: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
    first_seen_us: i64,
    order: u64,
    total_len: Option<usize>,
}

/// Bounded IPv4 fragment reassembler keyed by `(src, dst, id, proto)`.
#[derive(Clone, Debug)]
pub struct IpFragmentReassembler {
    max_frag_count: usize,
    max_frag_bytes: usize,
    max_total_bytes: usize,
    frag_timeout_us: i64,
    entries: HashMap<FragmentKey, FragmentEntry>,
    /// Ordered index `(first_seen_us_sort_key, insertion_order) -> key` for O(log N)
    /// expiry and oldest-entry eviction.
    ordered: BTreeMap<(u64, u64), FragmentKey>,
    total_bytes: usize,
    pushes: u64,
    next_order: u64,
    last_expire_us: Option<i64>,
    pub drops: u64,
}

impl Default for IpFragmentReassembler {
    fn default() -> Self {
        Self::with_config(&ReassemblyConfig::default())
    }
}

impl IpFragmentReassembler {
    /// Create a reassembler with explicit fragment bounds.
    pub fn new(max_frag_count: usize, max_frag_bytes: usize, frag_timeout_us: i64) -> Self {
        Self {
            max_frag_count,
            max_frag_bytes,
            max_total_bytes: ReassemblyConfig::default().max_global_bytes,
            frag_timeout_us,
            entries: HashMap::new(),
            ordered: BTreeMap::new(),
            total_bytes: 0,
            pushes: 0,
            next_order: 0,
            last_expire_us: None,
            drops: 0,
        }
    }

    /// Create a reassembler from a [`ReassemblyConfig`].
    pub fn with_config(config: &ReassemblyConfig) -> Self {
        let mut reassembler = Self::new(
            config.max_frag_count,
            config.max_frag_bytes,
            config.frag_timeout_us,
        );
        reassembler.max_total_bytes = config.max_global_bytes;
        reassembler
    }

    /// Total number of dropped fragment groups (limits, oversize, or timeout).
    pub fn drops(&self) -> u64 {
        self.drops
    }

    /// Number of incomplete fragment groups currently buffered.
    pub fn pending(&self) -> usize {
        self.entries.len()
    }

    /// Expire stale fragment groups relative to `now_us`.
    pub fn expire(&mut self, now_us: i64) {
        let mut expired: Vec<FragmentKey> = Vec::new();
        for &key in self.ordered.values() {
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if now_us.saturating_sub(entry.first_seen_us) > self.frag_timeout_us {
                expired.push(key);
            } else {
                // `ordered` is sorted by first-seen timestamp, so no later entry
                // can be older than the current one.
                break;
            }
        }
        for key in expired {
            if self.remove_entry(key) {
                self.drops = self.drops.saturating_add(1);
            }
        }
        self.last_expire_us = Some(now_us);
    }

    fn should_expire(&mut self, now_us: i64) -> bool {
        if self.pushes.is_multiple_of(EXPIRE_EVERY_PUSHES) {
            return true;
        }
        match self.last_expire_us {
            None => true,
            Some(last) => now_us.saturating_sub(last) > self.frag_timeout_us,
        }
    }

    fn evict_oldest_except(&mut self, skip: Option<FragmentKey>) -> bool {
        let oldest = self
            .ordered
            .values()
            .find(|&&candidate| Some(candidate) != skip)
            .copied();
        let Some(key) = oldest else {
            return false;
        };
        if self.remove_entry(key) {
            self.drops = self.drops.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn remove_entry(&mut self, key: FragmentKey) -> bool {
        if let Some(entry) = self.entries.remove(&key) {
            self.ordered
                .remove(&(ts_order_key(entry.first_seen_us), entry.order));
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
            true
        } else {
            false
        }
    }

    /// Feed one fragment. `fragment_offset` and `payload.len()` are in bytes.
    pub fn push(
        &mut self,
        key: FragmentKey,
        fragment_offset: usize,
        more_fragments: bool,
        payload: &[u8],
        now_us: i64,
    ) -> FragmentOutcome {
        if self.should_expire(now_us) {
            self.expire(now_us);
        }
        self.pushes = self.pushes.saturating_add(1);

        let end = match fragment_offset.checked_add(payload.len()) {
            Some(v) => v,
            None => {
                self.drop_key(key);
                return FragmentOutcome::Dropped;
            }
        };
        if end > self.max_frag_bytes {
            self.drop_key(key);
            return FragmentOutcome::Dropped;
        }

        if more_fragments && payload.is_empty() {
            // Empty non-final fragment is malformed; drop the group.
            self.drop_key(key);
            return FragmentOutcome::Dropped;
        }

        let prefer_new = !self.entries.contains_key(&key);
        if prefer_new {
            while self.entries.len() >= MAX_ACTIVE_FRAGMENTS {
                if !self.evict_oldest_except(Some(key)) {
                    break;
                }
            }
        }
        if self.total_bytes.saturating_add(payload.len()) > self.max_total_bytes {
            while self.total_bytes.saturating_add(payload.len()) > self.max_total_bytes {
                if !self.evict_oldest_except(Some(key)) {
                    break;
                }
            }
            if self.total_bytes.saturating_add(payload.len()) > self.max_total_bytes {
                self.drop_key(key);
                return FragmentOutcome::Dropped;
            }
        }
        if prefer_new {
            let order = self.next_order;
            self.next_order = self.next_order.saturating_add(1);
            self.entries.insert(
                key,
                FragmentEntry {
                    fragments: BTreeMap::new(),
                    bytes: 0,
                    first_seen_us: now_us,
                    order,
                    total_len: None,
                },
            );
            self.ordered.insert((ts_order_key(now_us), order), key);
        }

        let mut drop_decision = false;
        let mut complete = None;
        let mut byte_delta: isize = 0;
        {
            let Some(entry) = self.entries.get_mut(&key) else {
                return FragmentOutcome::Dropped;
            };
            let mut accepted = false;
            let is_duplicate = entry.fragments.contains_key(&fragment_offset);
            if is_duplicate {
                let old_len = entry
                    .fragments
                    .get(&fragment_offset)
                    .map(|v| v.len())
                    .unwrap_or(0);
                if payload.len() >= old_len {
                    entry.bytes = entry.bytes.saturating_sub(old_len) + payload.len();
                    entry.fragments.insert(fragment_offset, payload.to_vec());
                    byte_delta = payload.len() as isize - old_len as isize;
                    accepted = true;
                }
                if entry.bytes > self.max_frag_bytes {
                    drop_decision = true;
                }
            } else {
                let new_count = entry.fragments.len() + 1;
                let new_bytes = entry.bytes.saturating_add(payload.len());
                if new_count > self.max_frag_count || new_bytes > self.max_frag_bytes {
                    drop_decision = true;
                } else {
                    entry.bytes = new_bytes;
                    entry.fragments.insert(fragment_offset, payload.to_vec());
                    byte_delta = payload.len() as isize;
                    accepted = true;
                }
            }
            if !drop_decision {
                if accepted && !more_fragments {
                    entry.total_len = Some(end);
                }
                if let Some(total_len) = entry.total_len {
                    complete = reassemble_entry(entry, total_len);
                }
            }
        }
        if byte_delta > 0 {
            self.total_bytes = self.total_bytes.saturating_add(byte_delta as usize);
        } else if byte_delta < 0 {
            self.total_bytes = self.total_bytes.saturating_sub(byte_delta.unsigned_abs());
        }

        if drop_decision {
            self.drop_key(key);
            return FragmentOutcome::Dropped;
        }

        if let Some(data) = complete {
            self.remove_entry(key);
            return FragmentOutcome::Complete(data);
        }

        FragmentOutcome::Pending
    }

    fn drop_key(&mut self, key: FragmentKey) {
        if self.remove_entry(key) {
            self.drops = self.drops.saturating_add(1);
        } else if !self.entries.contains_key(&key) {
            // A fresh fragment that failed validation was still counted as a drop.
            self.drops = self.drops.saturating_add(1);
        }
    }
}

fn ts_order_key(ts_us: i64) -> u64 {
    // Biased cast preserves signed ordering of `i64` timestamps in `u64` keys.
    (ts_us as u64) ^ (1u64 << 63)
}

fn reassemble_entry(entry: &FragmentEntry, total_len: usize) -> Option<Vec<u8>> {
    if total_len > 0 && !entry.fragments.contains_key(&0) {
        return None;
    }
    let mut out = Vec::with_capacity(total_len.min(1 << 20));
    let mut expected = 0usize;
    for (&offset, data) in &entry.fragments {
        if offset > expected {
            return None;
        }
        let end = offset.checked_add(data.len())?;
        if end <= expected {
            continue;
        }
        let skip = expected - offset;
        let take_end = end.min(total_len);
        if take_end <= expected {
            continue;
        }
        let take_skip = skip;
        let take_len = take_end - expected;
        if take_skip + take_len > data.len() {
            return None;
        }
        out.extend_from_slice(&data[take_skip..take_skip + take_len]);
        expected = take_end;
        if expected == total_len {
            break;
        }
    }
    if expected == total_len {
        Some(out)
    } else {
        None
    }
}

/// Returns true when wrapping TCP sequence number `a` precedes `b`.
pub fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[derive(Clone, Debug)]
struct DirectionSegment {
    seq: u32,
    data: Vec<u8>,
}

const MAX_TCP_SEGMENTS_PER_DIR: usize = 8_192;
const OVERLAP_SCAN_WINDOW: usize = 128;
const MAX_TRIM_PASSES: usize = 4;

/// Bounded bidirectional TCP segment assembler with wrapping sequence handling.
#[derive(Clone, Debug)]
pub struct TcpStreamAssembler {
    max_bytes: usize,
    stored_bytes: usize,
    truncated: bool,
    truncation_reason: Option<&'static str>,
    a2b: Vec<DirectionSegment>,
    b2a: Vec<DirectionSegment>,
}

impl TcpStreamAssembler {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            stored_bytes: 0,
            truncated: false,
            truncation_reason: None,
            a2b: Vec::new(),
            b2a: Vec::new(),
        }
    }

    fn mark_truncated(&mut self, reason: &'static str) {
        self.truncated = true;
        if self.truncation_reason.is_none() {
            self.truncation_reason = Some(reason);
        }
    }

    /// Whether any pushed payload was clipped by the configured byte bound.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Machine-readable reason for the first truncation, if any.
    pub fn truncation_reason(&self) -> Option<&'static str> {
        self.truncation_reason
    }

    /// Number of payload bytes currently retained.
    pub fn stored_bytes(&self) -> usize {
        self.stored_bytes
    }

    /// Push one TCP payload segment. Empty payloads (SYN/FIN/ACK) are ignored.
    /// Exact retransmissions / fully covered overlaps do not consume `max_bytes`.
    pub fn push(&mut self, is_b2a: bool, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        // Hard per-direction segment cap + bounded fixed-point overlap trim (O(1) per push)
        // to prevent O(N^2) CPU amplification on crafted 1-byte TCP segment floods.
        // Before hitting the segment cap, compact contiguous/overlapping segments so
        // normal large streams (e.g. ~11.4 MiB / 8,192+ segments) are not dropped.
        let needs_compaction = {
            let dir = if is_b2a { &self.b2a } else { &self.a2b };
            dir.len() >= MAX_TCP_SEGMENTS_PER_DIR
        };
        if needs_compaction {
            let still_full = {
                let dir = if is_b2a { &mut self.b2a } else { &mut self.a2b };
                compact_direction_segments(dir);
                dir.len() >= MAX_TCP_SEGMENTS_PER_DIR
            };
            if still_full {
                self.mark_truncated("segment_limit");
                return;
            }
        }
        let dir = if is_b2a { &self.b2a } else { &self.a2b };
        let mut eff_seq = seq;
        let mut eff_slice = payload;
        for _ in 0..MAX_TRIM_PASSES {
            let mut changed = false;
            for existing in dir.iter().rev().take(OVERLAP_SCAN_WINDOW) {
                let ex_start = existing.seq;
                let ex_len = existing.data.len() as u32;
                let lead_off = eff_seq.wrapping_sub(ex_start) as i32;
                if lead_off >= 0 && (lead_off as u32) < ex_len {
                    let overlap = (ex_len - lead_off as u32) as usize;
                    if overlap >= eff_slice.len() {
                        return;
                    }
                    let Some(remaining_slice) = eff_slice.get(overlap..) else {
                        return;
                    };
                    eff_seq = eff_seq.wrapping_add(overlap as u32);
                    eff_slice = remaining_slice;
                    changed = true;
                    continue;
                }
                let tail_off = ex_start.wrapping_sub(eff_seq) as i32;
                if tail_off > 0 && (tail_off as usize) < eff_slice.len() {
                    let tail_end = (tail_off as u32).saturating_add(ex_len) as usize;
                    if tail_end >= eff_slice.len() {
                        let Some(prefix) = eff_slice.get(..tail_off as usize) else {
                            break;
                        };
                        eff_slice = prefix;
                        changed = true;
                    }
                }
            }
            if !changed || eff_slice.is_empty() {
                break;
            }
        }
        if eff_slice.is_empty() {
            return;
        }
        if self.stored_bytes >= self.max_bytes {
            self.mark_truncated("max_bytes");
            return;
        }
        let remaining = self.max_bytes - self.stored_bytes;
        let take = eff_slice.len().min(remaining);
        if take < eff_slice.len() {
            self.mark_truncated("max_bytes");
        }
        if take == 0 {
            return;
        }
        let Some(take_slice) = eff_slice.get(..take) else {
            return;
        };
        let segment = DirectionSegment {
            seq: eff_seq,
            data: take_slice.to_vec(),
        };
        self.stored_bytes += take;
        if is_b2a {
            self.b2a.push(segment);
        } else {
            self.a2b.push(segment);
        }
    }

    /// Alias for [`Self::push`].
    pub fn push_segment(&mut self, is_b2a: bool, seq: u32, payload: &[u8]) {
        self.push(is_b2a, seq, payload);
    }

    /// Reassemble retained segments, sorting by wrapping sequence number,
    /// discarding retransmitted/overlapping bytes, and preserving gaps as
    /// separate contiguous chunks.
    pub fn assemble(&self) -> Vec<StreamSegment> {
        let mut out = Vec::with_capacity(2);
        for (is_b2a, segments) in [(false, &self.a2b), (true, &self.b2a)] {
            for chunk in assemble_direction(segments) {
                if !chunk.is_empty() {
                    out.push(StreamSegment {
                        is_b2a,
                        data: chunk,
                    });
                }
            }
        }
        out
    }

    /// Assemble only one direction (`a2b == false`, `b2a == true`).
    pub fn assemble_direction_only(&self, is_b2a: bool) -> Vec<u8> {
        let segments = if is_b2a { &self.b2a } else { &self.a2b };
        assemble_direction_single(segments)
    }
}

fn sorted_direction_refs(segments: &[DirectionSegment]) -> Vec<&DirectionSegment> {
    let mut refs: Vec<&DirectionSegment> = Vec::with_capacity(segments.len());
    refs.extend(segments.iter());
    if let Some(first) = refs.first() {
        let base = first.seq;
        refs.sort_unstable_by_key(|seg| seg.seq.wrapping_sub(base) as i32);
    }
    refs
}

/// Merge contiguous and overlapping segments in place, preserving unique bytes
/// in wrapping sequence order. Used to keep the per-direction segment table
/// compact when a large stream accumulates many sequential segments.
fn compact_direction_segments(segments: &mut Vec<DirectionSegment>) {
    if segments.len() < 2 {
        return;
    }
    let Some(base) = segments.first().map(|seg| seg.seq) else {
        return;
    };
    segments.sort_by_key(|seg| seg.seq.wrapping_sub(base) as i32);
    let mut merged: Vec<DirectionSegment> = Vec::with_capacity(segments.len());
    for seg in segments.drain(..) {
        if seg.data.is_empty() {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            let last_end = last.seq.wrapping_add(last.data.len() as u32);
            let diff = seg.seq.wrapping_sub(last_end) as i32;
            if diff <= 0 {
                let skip = last_end.wrapping_sub(seg.seq) as usize;
                if let Some(tail) = seg.data.get(skip..)
                    && !tail.is_empty()
                {
                    last.data.extend_from_slice(tail);
                }
                continue;
            }
        }
        merged.push(seg);
    }
    *segments = merged;
}

/// One TCP payload segment supplied to [`reassemble_tcp_seq_ordered`].
#[derive(Clone, Copy, Debug)]
pub struct TcpSeqSegment<'a> {
    pub seq: Option<u32>,
    pub pkt_idx: u32,
    pub data: &'a [u8],
}

/// A contiguous reassembled TCP chunk with packet-offset provenance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpReassembledChunk {
    pub data: Vec<u8>,
    /// `(byte offset inside `data`, source packet index)` pairs.
    pub offsets: Vec<(usize, u32)>,
}

fn reassemble_tcp_flat(
    segments: &[TcpSeqSegment<'_>],
    max_bytes: usize,
) -> Vec<TcpReassembledChunk> {
    let mut chunk = TcpReassembledChunk::default();
    let mut total = 0usize;
    for seg in segments {
        if total >= max_bytes {
            break;
        }
        if seg.data.is_empty() {
            continue;
        }
        let remaining = max_bytes.saturating_sub(total);
        let take = seg.data.len().min(remaining);
        if take == 0 {
            break;
        }
        let Some(prefix) = seg.data.get(..take) else {
            continue;
        };
        chunk.offsets.push((chunk.data.len(), seg.pkt_idx));
        chunk.data.extend_from_slice(prefix);
        total = total.saturating_add(take);
    }
    if chunk.data.is_empty() {
        Vec::new()
    } else {
        vec![chunk]
    }
}

/// Reassemble one direction of TCP payload segments in sequence order, trimming
/// retransmitted/overlapping bytes, splitting output at sequence gaps, and
/// recording packet-offset provenance for each appended segment.
///
/// `max_bytes` bounds the total output across all returned chunks. When any
/// segment lacks a sequence number, segments are concatenated in input order
/// instead of being sorted. This function never panics on malformed input.
pub fn reassemble_tcp_seq_ordered(
    segments: &[TcpSeqSegment<'_>],
    max_bytes: usize,
) -> Vec<TcpReassembledChunk> {
    if segments.is_empty() || max_bytes == 0 {
        return Vec::new();
    }
    let has_seq = segments.iter().all(|seg| seg.seq.is_some());
    if !has_seq {
        return reassemble_tcp_flat(segments, max_bytes);
    }
    let Some(base) = segments.first().and_then(|seg| seg.seq) else {
        return reassemble_tcp_flat(segments, max_bytes);
    };

    let mut refs: Vec<&TcpSeqSegment<'_>> = segments.iter().collect();
    refs.sort_by_key(|seg| {
        let rel = match seg.seq {
            Some(seq) => seq.wrapping_sub(base) as i32,
            None => i32::MAX,
        };
        (rel, seg.pkt_idx)
    });

    let mut chunks: Vec<TcpReassembledChunk> = Vec::new();
    let mut cur = TcpReassembledChunk::default();
    let mut total_bytes = 0usize;
    let mut started = false;
    let mut next_seq = 0u32;

    for seg in refs {
        if total_bytes >= max_bytes {
            break;
        }
        if seg.data.is_empty() {
            continue;
        }
        let Some(seq) = seg.seq else {
            continue;
        };
        let slice: &[u8] = if !started {
            started = true;
            seg.data
        } else {
            let diff = seq.wrapping_sub(next_seq) as i32;
            if diff < 0 {
                let skip = next_seq.wrapping_sub(seq) as usize;
                let Some(tail) = seg.data.get(skip..) else {
                    continue;
                };
                if tail.is_empty() {
                    continue;
                }
                tail
            } else if diff > 0 {
                if !cur.data.is_empty() {
                    chunks.push(std::mem::take(&mut cur));
                }
                seg.data
            } else {
                seg.data
            }
        };
        let remaining = max_bytes.saturating_sub(total_bytes);
        let take = slice.len().min(remaining);
        if take == 0 {
            break;
        }
        let Some(prefix) = slice.get(..take) else {
            break;
        };
        cur.offsets.push((cur.data.len(), seg.pkt_idx));
        cur.data.extend_from_slice(prefix);
        total_bytes = total_bytes.saturating_add(take);
        next_seq = seq.wrapping_add(seg.data.len() as u32);
        if take < slice.len() {
            break;
        }
    }
    if !cur.data.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn assemble_direction(segments: &[DirectionSegment]) -> Vec<Vec<u8>> {
    if segments.is_empty() {
        return Vec::new();
    }
    let total_bytes: usize = segments
        .iter()
        .map(|seg| seg.data.len())
        .fold(0usize, |acc, len| acc.saturating_add(len));
    let refs = sorted_direction_refs(segments);

    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::with_capacity(total_bytes);
    let mut started = false;
    let mut next_seq = 0u32;

    for seg in refs {
        if seg.data.is_empty() {
            continue;
        }
        if !started {
            cur.extend_from_slice(&seg.data);
            next_seq = seg.seq.wrapping_add(seg.data.len() as u32);
            started = true;
            continue;
        }
        let diff = seg.seq.wrapping_sub(next_seq) as i32;
        if diff < 0 {
            // Retransmission / overlap: skip already covered prefix.
            let skip = next_seq.wrapping_sub(seg.seq) as usize;
            if skip < seg.data.len() {
                let tail = &seg.data[skip..];
                cur.extend_from_slice(tail);
                next_seq = next_seq.wrapping_add(tail.len() as u32);
            }
        } else if diff == 0 {
            cur.extend_from_slice(&seg.data);
            next_seq = next_seq.wrapping_add(seg.data.len() as u32);
        } else {
            // Gap: preserve current contiguous chunk and start another.
            if !cur.is_empty() {
                chunks.push(std::mem::take(&mut cur));
            }
            cur.extend_from_slice(&seg.data);
            next_seq = seg.seq.wrapping_add(seg.data.len() as u32);
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn assemble_direction_single(segments: &[DirectionSegment]) -> Vec<u8> {
    if segments.is_empty() {
        return Vec::new();
    }
    let total_bytes: usize = segments
        .iter()
        .map(|seg| seg.data.len())
        .fold(0usize, |acc, len| acc.saturating_add(len));
    let refs = sorted_direction_refs(segments);
    let mut out: Vec<u8> = Vec::with_capacity(total_bytes);
    let mut started = false;
    let mut next_seq = 0u32;

    for seg in refs {
        if seg.data.is_empty() {
            continue;
        }
        if !started {
            out.extend_from_slice(&seg.data);
            next_seq = seg.seq.wrapping_add(seg.data.len() as u32);
            started = true;
            continue;
        }
        let diff = seg.seq.wrapping_sub(next_seq) as i32;
        if diff < 0 {
            let skip = next_seq.wrapping_sub(seg.seq) as usize;
            if skip < seg.data.len() {
                let tail = &seg.data[skip..];
                out.extend_from_slice(tail);
                next_seq = next_seq.wrapping_add(tail.len() as u32);
            }
        } else {
            out.extend_from_slice(&seg.data);
            next_seq = seg.seq.wrapping_add(seg.data.len() as u32);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FragmentKey {
        FragmentKey::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            42,
            17,
        )
    }

    #[test]
    fn reassembles_two_ipv4_fragments() {
        let mut r = IpFragmentReassembler::new(16, 1024 * 1024, 30_000_000);
        let first = b"hello wo";
        let second = b"rld";
        assert_eq!(r.push(key(), 0, true, first, 100), FragmentOutcome::Pending);
        assert_eq!(
            r.push(key(), 8, false, second, 200),
            FragmentOutcome::Complete(b"hello world".to_vec())
        );
        assert_eq!(r.drops(), 0);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn drops_when_fragment_count_exceeded() {
        let mut r = IpFragmentReassembler::new(2, 1024, 30_000_000);
        assert_eq!(r.push(key(), 0, true, b"aaaa", 1), FragmentOutcome::Pending);
        assert_eq!(r.push(key(), 8, true, b"bbbb", 2), FragmentOutcome::Pending);
        assert_eq!(
            r.push(key(), 16, true, b"cccc", 3),
            FragmentOutcome::Dropped
        );
        assert_eq!(r.drops(), 1);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn drops_when_fragment_bytes_exceeded() {
        let mut r = IpFragmentReassembler::new(16, 20, 30_000_000);
        assert_eq!(
            r.push(key(), 0, true, &[0u8; 16], 1),
            FragmentOutcome::Pending
        );
        assert_eq!(
            r.push(key(), 16, false, &[0u8; 8], 2),
            FragmentOutcome::Dropped
        );
        assert_eq!(r.drops(), 1);
    }

    #[test]
    fn expires_timed_out_fragments() {
        let mut r = IpFragmentReassembler::new(16, 1024, 100);
        assert_eq!(
            r.push(key(), 0, true, b"abcd", 1_000),
            FragmentOutcome::Pending
        );
        assert_eq!(
            r.push(key(), 8, false, b"efgh", 1_101),
            FragmentOutcome::Pending
        );
        assert_eq!(r.drops(), 1);
        assert_eq!(r.pending(), 1);
    }

    #[test]
    fn active_fragment_table_is_bounded_with_oldest_eviction() {
        let mut r = IpFragmentReassembler::new(16, 1024 * 1024, 30_000_000);
        let total = MAX_ACTIVE_FRAGMENTS + 128;
        for i in 0..total {
            let key = FragmentKey::new(
                Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xff) as u8),
                Ipv4Addr::new(10, 1, 0, 1),
                i as u16,
                17,
            );
            let outcome = r.push(key, 0, true, b"abcd", i as i64);
            assert_eq!(outcome, FragmentOutcome::Pending);
            assert!(r.pending() <= MAX_ACTIVE_FRAGMENTS);
        }
        assert!(r.pending() <= MAX_ACTIVE_FRAGMENTS);
        assert!(r.drops() > 0);
    }

    #[test]
    fn tcp_reassembles_out_of_order_and_skips_retransmit() {
        let mut a = TcpStreamAssembler::new(1024);
        a.push(false, 102, b"llo");
        a.push(false, 100, b"hello");
        a.push(false, 100, b"hello"); // retransmit
        a.push(false, 104, b"o world!"); // partial overlap with covered bytes
        a.push(false, 105, b" world!"); // overlapping with inconsistent tail skipped
        let segs = a.assemble();
        assert_eq!(segs.len(), 1);
        assert!(!segs[0].is_b2a);
        assert_eq!(segs[0].data, b"hello world!");
        assert!(!a.is_truncated());
    }

    #[test]
    fn tcp_handles_sequence_wraparound() {
        let mut a = TcpStreamAssembler::new(1024);
        a.push(false, 0xffff_fffe, b"abcd");
        a.push(false, 0x0000_0002, b"ef");
        let segs = a.assemble();
        assert_eq!(segs[0].data, b"abcdef");
    }

    #[test]
    fn tcp_truncates_at_stream_bound() {
        let mut a = TcpStreamAssembler::new(4);
        a.push(false, 10, b"abcdef");
        let segs = a.assemble();
        assert_eq!(segs[0].data, b"abcd");
        assert!(a.is_truncated());
    }

    #[test]
    fn tcp_assembles_both_directions_separately() {
        let mut a = TcpStreamAssembler::new(1024);
        a.push(false, 1, b"ping");
        a.push(true, 50, b"pong");
        let segs = a.assemble();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].data, b"ping");
        assert!(!segs[0].is_b2a);
        assert_eq!(segs[1].data, b"pong");
        assert!(segs[1].is_b2a);
    }

    #[test]
    fn tcp_large_sequential_stream_compacts_instead_of_dropping() {
        let mut a = TcpStreamAssembler::new(32 * 1024 * 1024);
        let chunk = vec![0x5au8; 1460];
        let segments = MAX_TCP_SEGMENTS_PER_DIR + 512;
        let mut seq = 1000u32;
        for _ in 0..segments {
            a.push(false, seq, &chunk);
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        assert!(!a.is_truncated());
        assert_eq!(a.truncation_reason(), None);
        assert_eq!(a.stored_bytes(), segments * chunk.len());
        let segs = a.assemble();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].data.len(), segments * chunk.len());
    }

    #[test]
    fn tcp_discontiguous_segment_flood_sets_explicit_truncation_reason() {
        let mut a = TcpStreamAssembler::new(1024 * 1024);
        let mut seq = 0u32;
        for _ in 0..=MAX_TCP_SEGMENTS_PER_DIR {
            a.push(false, seq, b"x");
            seq = seq.wrapping_add(2);
        }
        assert!(a.is_truncated());
        assert_eq!(a.truncation_reason(), Some("segment_limit"));
    }

    #[test]
    fn tcp_ordered_reassembly_sorts_trims_and_maps_packet_offsets() {
        let segs = [
            TcpSeqSegment {
                seq: Some(105),
                pkt_idx: 3,
                data: b"world",
            },
            TcpSeqSegment {
                seq: Some(100),
                pkt_idx: 1,
                data: b"hello",
            },
            TcpSeqSegment {
                seq: Some(103),
                pkt_idx: 2,
                data: b"lo",
            },
            TcpSeqSegment {
                seq: Some(200),
                pkt_idx: 4,
                data: b"gap",
            },
        ];
        let chunks = reassemble_tcp_seq_ordered(&segs, 1024);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].data, b"helloworld");
        assert_eq!(chunks[0].offsets, vec![(0, 1), (5, 3)]);
        assert_eq!(chunks[1].data, b"gap");
        assert_eq!(chunks[1].offsets, vec![(0, 4)]);
    }

    #[test]
    fn tcp_ordered_reassembly_falls_back_to_input_order_without_sequences() {
        let segs = [
            TcpSeqSegment {
                seq: None,
                pkt_idx: 1,
                data: b"abc",
            },
            TcpSeqSegment {
                seq: Some(100),
                pkt_idx: 2,
                data: b"def",
            },
        ];
        let chunks = reassemble_tcp_seq_ordered(&segs, 5);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].data, b"abcde");
        assert_eq!(chunks[0].offsets, vec![(0, 1), (3, 2)]);
    }
}
