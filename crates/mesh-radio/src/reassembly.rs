//! Bounded deterministic packet-radio fragment reassembly and managed-flooding deduplication.
//!
//! Uses strictly `BTreeMap`, `BTreeSet`, and `VecDeque` (zero `HashMap`/`HashSet`), enforcing:
//! - Out-of-order and idempotent duplicate fragment delivery.
//! - Rejection of conflicting fragment totals, sizes, or payloads for the same `(kind, msg_id)`.
//! - Monotonic age-based eviction when concurrent inflight messages reach `MAX_INFLIGHT_MESSAGES`.
//! - Bounded FIFO `DedupeRing` keyed by `(kind, msg_id, blake3_prefix64)` to suppress already
//!   completed flood retransmissions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::RadioError;
use crate::frame::{MAX_RADIO_MESSAGE_BYTES, RadioFragment, RadioPayloadKind};

/// Maximum concurrent incomplete radio messages held in [`ReassemblyTable`].
pub const MAX_INFLIGHT_MESSAGES: usize = 64;

/// Maximum completed message fingerprints retained in [`DedupeRing`] to suppress flood storms.
pub const DEDUPE_RING_CAPACITY: usize = 256;

/// Completed message reassembled from verified [`RadioFragment`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledMessage {
    pub kind: RadioPayloadKind,
    pub msg_id: u16,
    pub payload: Vec<u8>,
    pub fragment_count: u8,
}

type DedupeKey = (RadioPayloadKind, u16, u64);

fn blake3_prefix64(payload: &[u8]) -> u64 {
    let hash = blake3::hash(payload);
    let b = hash.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Bounded FIFO deduplication ring keyed by `(kind, msg_id, blake3_prefix64)`.
#[derive(Debug, Clone)]
pub struct DedupeRing {
    capacity: usize,
    set: BTreeSet<DedupeKey>,
    order: VecDeque<DedupeKey>,
}

impl Default for DedupeRing {
    fn default() -> Self {
        Self::new(DEDUPE_RING_CAPACITY)
    }
}

impl DedupeRing {
    /// Create a [`DedupeRing`] retaining up to `capacity` unique fingerprints.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            set: BTreeSet::new(),
            order: VecDeque::with_capacity(capacity.min(DEDUPE_RING_CAPACITY)),
        }
    }

    /// Return `true` iff `key` is already present in the ring.
    #[must_use]
    pub fn contains(&self, key: &DedupeKey) -> bool {
        self.set.contains(key)
    }

    /// Record `key`, returning `true` if newly inserted or `false` if already present (duplicate).
    pub fn insert(&mut self, key: DedupeKey) -> bool {
        if self.capacity == 0 {
            return true;
        }
        if self.set.contains(&key) {
            return false;
        }
        while self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.set.insert(key);
        self.order.push_back(key);
        true
    }

    /// Current number of retained fingerprints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Return `true` iff the ring is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

#[derive(Debug, Clone)]
struct InflightEntry {
    frag_total: u8,
    non_final_len: Option<usize>,
    fragments: BTreeMap<u8, Vec<u8>>,
    last_touch_seq: u64,
}

/// Deterministic fragment reassembly table with monotonic age eviction and flood deduplication.
#[derive(Debug, Clone)]
pub struct ReassemblyTable {
    max_inflight: usize,
    inflight: BTreeMap<(RadioPayloadKind, u16), InflightEntry>,
    clock_seq: u64,
    dedupe: DedupeRing,
    deduped_count: u64,
}

impl Default for ReassemblyTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ReassemblyTable {
    /// Construct a [`ReassemblyTable`] with default [`MAX_INFLIGHT_MESSAGES`] and
    /// [`DEDUPE_RING_CAPACITY`] bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_INFLIGHT_MESSAGES, DEDUPE_RING_CAPACITY)
    }

    /// Construct a [`ReassemblyTable`] with explicit inflight and dedupe capacities.
    #[must_use]
    pub fn with_limits(max_inflight: usize, dedupe_capacity: usize) -> Self {
        Self {
            max_inflight: max_inflight.max(1),
            inflight: BTreeMap::new(),
            clock_seq: 0,
            dedupe: DedupeRing::new(dedupe_capacity),
            deduped_count: 0,
        }
    }

    /// Number of currently incomplete inflight messages.
    #[must_use]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    /// Number of completed message fingerprints currently tracked in the dedupe ring.
    #[must_use]
    pub fn dedupe_len(&self) -> usize {
        self.dedupe.len()
    }

    /// Total number of duplicate completed messages suppressed by the dedupe ring.
    #[must_use]
    pub const fn deduped_count(&self) -> u64 {
        self.deduped_count
    }

    fn next_touch(&mut self) -> u64 {
        self.clock_seq = self.clock_seq.saturating_add(1);
        self.clock_seq
    }

    fn evict_oldest_inflight(&mut self) {
        if let Some(oldest_key) = self
            .inflight
            .iter()
            .min_by_key(|(_, entry)| entry.last_touch_seq)
            .map(|(&k, _)| k)
        {
            self.inflight.remove(&oldest_key);
        }
    }

    /// Ingest a verified [`RadioFragment`].
    ///
    /// - Returns `Ok(Some(ReassembledMessage))` when all fragments of a new message have arrived.
    /// - Returns `Ok(None)` when awaiting additional fragments, when receiving an identical
    ///   duplicate fragment, or when suppressing an already-completed flood duplicate.
    /// - Fails closed with [`RadioError::ConflictingFragment`] on inconsistent fragment totals,
    ///   sizes, or conflicting bytes for the same `(kind, msg_id)`.
    pub fn push_fragment(
        &mut self,
        frag: RadioFragment,
    ) -> Result<Option<ReassembledMessage>, RadioError> {
        if frag.frag_total == 0 || frag.frag_idx >= frag.frag_total || frag.payload.is_empty() {
            return Err(RadioError::InvalidFragmentHeader {
                frag_idx: frag.frag_idx,
                frag_total: frag.frag_total,
            });
        }

        // Single-fragment fast path: bypass inflight table entirely.
        if frag.frag_total == 1 {
            if frag.payload.len() > MAX_RADIO_MESSAGE_BYTES {
                return Err(RadioError::ConflictingFragment {
                    kind: frag.kind,
                    msg_id: frag.msg_id,
                    detail: format!(
                        "single fragment length {} exceeds MAX_RADIO_MESSAGE_BYTES ({MAX_RADIO_MESSAGE_BYTES})",
                        frag.payload.len()
                    ),
                });
            }
            let dedupe_key = (frag.kind, frag.msg_id, blake3_prefix64(&frag.payload));
            if !self.dedupe.insert(dedupe_key) {
                self.deduped_count = self.deduped_count.saturating_add(1);
                return Ok(None);
            }
            return Ok(Some(ReassembledMessage {
                kind: frag.kind,
                msg_id: frag.msg_id,
                payload: frag.payload,
                fragment_count: 1,
            }));
        }

        let key = (frag.kind, frag.msg_id);
        let touch = self.next_touch();

        if !self.inflight.contains_key(&key) {
            if self.inflight.len() >= self.max_inflight {
                self.evict_oldest_inflight();
            }
            self.inflight.insert(
                key,
                InflightEntry {
                    frag_total: frag.frag_total,
                    non_final_len: None,
                    fragments: BTreeMap::new(),
                    last_touch_seq: touch,
                },
            );
        }

        let completed = {
            let entry = self
                .inflight
                .get_mut(&key)
                .expect("inflight entry present after insert");
            if entry.frag_total != frag.frag_total {
                return Err(RadioError::ConflictingFragment {
                    kind: frag.kind,
                    msg_id: frag.msg_id,
                    detail: format!(
                        "conflicting frag_total: expected {}, got {}",
                        entry.frag_total, frag.frag_total
                    ),
                });
            }

            if let Some(existing) = entry.fragments.get(&frag.frag_idx) {
                if existing == &frag.payload {
                    entry.last_touch_seq = touch;
                    return Ok(None);
                }
                return Err(RadioError::ConflictingFragment {
                    kind: frag.kind,
                    msg_id: frag.msg_id,
                    detail: format!(
                        "conflicting payload bytes for duplicate fragment index {}",
                        frag.frag_idx
                    ),
                });
            }

            let is_final = frag.frag_idx + 1 == frag.frag_total;
            if !is_final {
                if let Some(expected_len) = entry.non_final_len {
                    if frag.payload.len() != expected_len {
                        return Err(RadioError::ConflictingFragment {
                            kind: frag.kind,
                            msg_id: frag.msg_id,
                            detail: format!(
                                "conflicting non-final fragment size: expected {expected_len}, got {}",
                                frag.payload.len()
                            ),
                        });
                    }
                } else {
                    if let Some(final_frag) = entry.fragments.get(&(entry.frag_total - 1))
                        && final_frag.len() > frag.payload.len()
                    {
                        return Err(RadioError::ConflictingFragment {
                            kind: frag.kind,
                            msg_id: frag.msg_id,
                            detail: format!(
                                "final fragment size {} exceeds non-final fragment size {}",
                                final_frag.len(),
                                frag.payload.len()
                            ),
                        });
                    }
                    entry.non_final_len = Some(frag.payload.len());
                }
            } else if let Some(expected_len) = entry.non_final_len
                && frag.payload.len() > expected_len
            {
                return Err(RadioError::ConflictingFragment {
                    kind: frag.kind,
                    msg_id: frag.msg_id,
                    detail: format!(
                        "final fragment size {} exceeds non-final fragment size {expected_len}",
                        frag.payload.len()
                    ),
                });
            }

            entry.fragments.insert(frag.frag_idx, frag.payload);
            entry.last_touch_seq = touch;
            entry.fragments.len() == usize::from(entry.frag_total)
        };

        if !completed {
            return Ok(None);
        }

        let entry = self
            .inflight
            .remove(&key)
            .expect("completed inflight entry present");
        let total_len: usize = entry.fragments.values().map(Vec::len).sum();
        if total_len > MAX_RADIO_MESSAGE_BYTES {
            return Err(RadioError::ConflictingFragment {
                kind: frag.kind,
                msg_id: frag.msg_id,
                detail: format!(
                    "reassembled size {total_len} exceeds MAX_RADIO_MESSAGE_BYTES ({MAX_RADIO_MESSAGE_BYTES})"
                ),
            });
        }

        let mut payload = Vec::with_capacity(total_len);
        for idx in 0..entry.frag_total {
            if let Some(chunk) = entry.fragments.get(&idx) {
                payload.extend_from_slice(chunk);
            }
        }

        let dedupe_key = (frag.kind, frag.msg_id, blake3_prefix64(&payload));
        if !self.dedupe.insert(dedupe_key) {
            self.deduped_count = self.deduped_count.saturating_add(1);
            return Ok(None);
        }

        Ok(Some(ReassembledMessage {
            kind: frag.kind,
            msg_id: frag.msg_id,
            payload,
            fragment_count: entry.frag_total,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{RadioMtuProfile, fragment_payload, parse_fragment};

    #[test]
    fn reassembles_out_of_order_and_suppresses_duplicate_flood_storms() {
        let payload: Vec<u8> = (0..640u32).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let raw_frags = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::AuthCell640,
            42,
            &payload,
        )
        .expect("fragment 640 B");
        assert_eq!(raw_frags.len(), 3);

        let f0 = parse_fragment(&raw_frags[0], RadioMtuProfile::MeshtasticLoRa237).expect("f0");
        let f1 = parse_fragment(&raw_frags[1], RadioMtuProfile::MeshtasticLoRa237).expect("f1");
        let f2 = parse_fragment(&raw_frags[2], RadioMtuProfile::MeshtasticLoRa237).expect("f2");

        let mut table = ReassemblyTable::new();
        // Deliver out of order: f2, duplicate f2, f0, f1.
        assert!(table.push_fragment(f2.clone()).expect("push f2").is_none());
        assert!(
            table
                .push_fragment(f2.clone())
                .expect("duplicate f2 idempotent")
                .is_none()
        );
        assert_eq!(table.inflight_len(), 1);
        assert!(table.push_fragment(f0.clone()).expect("push f0").is_none());

        let msg = table
            .push_fragment(f1.clone())
            .expect("push f1")
            .expect("reassembled");
        assert_eq!(msg.kind, RadioPayloadKind::AuthCell640);
        assert_eq!(msg.msg_id, 42);
        assert_eq!(msg.fragment_count, 3);
        assert_eq!(msg.payload, payload);
        assert_eq!(table.inflight_len(), 0);
        assert_eq!(table.dedupe_len(), 1);
        assert_eq!(table.deduped_count(), 0);

        // Managed-flooding retransmission of the entire message is suppressed!
        assert!(table.push_fragment(f0).expect("flood f0").is_none());
        assert!(table.push_fragment(f1).expect("flood f1").is_none());
        assert!(table.push_fragment(f2).expect("flood f2").is_none());
        assert_eq!(table.deduped_count(), 1);
    }

    #[test]
    fn rejects_conflicting_totals_sizes_and_evicts_oldest_inflight() {
        let mut table = ReassemblyTable::with_limits(2, 16);

        let frag_a0 = RadioFragment {
            kind: RadioPayloadKind::Gossip256,
            msg_id: 1,
            frag_idx: 0,
            frag_total: 2,
            payload: vec![0xAA; 200],
            crc16: 0,
        };
        assert!(table.push_fragment(frag_a0).expect("a0").is_none());

        // Conflicting frag_total rejected.
        let bad_total = RadioFragment {
            kind: RadioPayloadKind::Gossip256,
            msg_id: 1,
            frag_idx: 1,
            frag_total: 3,
            payload: vec![0xBB; 56],
            crc16: 0,
        };
        assert!(matches!(
            table.push_fragment(bad_total),
            Err(RadioError::ConflictingFragment { msg_id: 1, .. })
        ));

        // Conflicting final fragment larger than non-final fragment rejected.
        let bad_size = RadioFragment {
            kind: RadioPayloadKind::Gossip256,
            msg_id: 1,
            frag_idx: 1,
            frag_total: 2,
            payload: vec![0xBB; 201],
            crc16: 0,
        };
        assert!(matches!(
            table.push_fragment(bad_size),
            Err(RadioError::ConflictingFragment { msg_id: 1, .. })
        ));

        // Conflicting payload on same frag_idx rejected.
        let bad_dup = RadioFragment {
            kind: RadioPayloadKind::Gossip256,
            msg_id: 1,
            frag_idx: 0,
            frag_total: 2,
            payload: vec![0xCC; 200],
            crc16: 0,
        };
        assert!(matches!(
            table.push_fragment(bad_dup),
            Err(RadioError::ConflictingFragment { msg_id: 1, .. })
        ));

        // Monotonic age eviction when exceeding max_inflight = 2.
        for msg_id in [2u16, 3u16] {
            let f = RadioFragment {
                kind: RadioPayloadKind::Gossip256,
                msg_id,
                frag_idx: 0,
                frag_total: 2,
                payload: vec![0x10; 100],
                crc16: 0,
            };
            assert!(table.push_fragment(f).expect("insert").is_none());
        }
        assert_eq!(table.inflight_len(), 2);
        // Oldest entry (msg_id = 1) was evicted; pushing msg_id = 1 frag 1 now starts fresh.
        let f_after_evict = RadioFragment {
            kind: RadioPayloadKind::Gossip256,
            msg_id: 1,
            frag_idx: 1,
            frag_total: 2,
            payload: vec![0x22; 50],
            crc16: 0,
        };
        assert!(table.push_fragment(f_after_evict).expect("fresh").is_none());
        assert_eq!(table.inflight_len(), 2);
    }
}
