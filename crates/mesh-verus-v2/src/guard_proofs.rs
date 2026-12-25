#![forbid(unsafe_code)]
//! Unbounded Verus proofs for `mesh-guard` Reference Monitor Invariants `I2`, `I4`,
//! `I6`, and `I7`, mirroring `crates/mesh-guard/src/{descriptor_pin,lease_ledger,continuity_guard}.rs`.
//!
//! Proves directly on executable Rust:
//! 1. `verify_sensitivity_lattice_monotonic` (`I4`): partial-order laws, join monotonicity,
//!    least-upper-bound property, `Public` identity, and `Sensitive` absorption.
//! 2. `verify_effective_annotations_conservative_top` (`I2`): omitted upstream hints resolve
//!    to the conservative top element `(false, true, false, true)` dominating all explicit values,
//!    and local operator overrides strictly take precedence.
//! 3. `verify_lease_checked_spend_and_nonce_fifo` (`I4`): checked-addition cumulative spend
//!    never overflows `i64` or exceeds `max_cumulative_spend_cents`; bounded FIFO nonce ring
//!    (`1 <= capacity <= MAX_TRACKED_NONCES`) preserves distinctness and rejects all non-evicted
//!    replays while leaving ledger state unchanged on any denial.
//! 4. `verify_dmr1_journal_torn_tail_idempotent` (`I6`): appending any incomplete trailing
//!    `DMR1` frame to a valid journal and recovering yields the exact same committed records,
//!    `tip_seq`, and `tip_chain_tag` as clean prefix replay, and truncation is idempotent.
//! 5. `verify_continuity_cyclic_thrash_soundness` (`I7`): `CyclicThrashDetector` flags
//!    `CyclicThrash { period_k, cycle_count }` iff periodic zero-sink repetition `F_t == F_{t-k}`
//!    holds across the configured window for some `k in 1..=4`.

use vstd::prelude::*;

verus! {

// ===========================================================================
// 1. Sensitivity Lattice (`I4` — `mesh-guard/src/lease_ledger.rs`)
// ===========================================================================

/// Two-point monotonic information-flow sensitivity lattice (`Public < Sensitive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitivityLabel {
    Public,
    Sensitive,
}

pub open spec fn spec_sensitivity_le(a: SensitivityLabel, b: SensitivityLabel) -> bool {
    match (a, b) {
        (SensitivityLabel::Public, _) => true,
        (SensitivityLabel::Sensitive, SensitivityLabel::Sensitive) => true,
        (SensitivityLabel::Sensitive, SensitivityLabel::Public) => false,
    }
}

pub open spec fn spec_sensitivity_join(a: SensitivityLabel, b: SensitivityLabel) -> SensitivityLabel {
    match (a, b) {
        (SensitivityLabel::Public, SensitivityLabel::Public) => SensitivityLabel::Public,
        _ => SensitivityLabel::Sensitive,
    }
}

impl SensitivityLabel {
    pub fn join(self, other: Self) -> (res: Self)
        ensures
            res == spec_sensitivity_join(self, other),
            spec_sensitivity_le(self, res),
            spec_sensitivity_le(other, res),
            self == SensitivityLabel::Sensitive ==> res == SensitivityLabel::Sensitive,
            other == SensitivityLabel::Sensitive ==> res == SensitivityLabel::Sensitive,
    {
        match (self, other) {
            (SensitivityLabel::Public, SensitivityLabel::Public) => SensitivityLabel::Public,
            _ => SensitivityLabel::Sensitive,
        }
    }

    pub fn is_sensitive(self) -> (res: bool)
        ensures
            res == (self == SensitivityLabel::Sensitive),
    {
        match self {
            SensitivityLabel::Sensitive => true,
            SensitivityLabel::Public => false,
        }
    }
}

/// Top-level theorem (`I4`): Sensitivity lattice partial-order laws, join monotonicity,
/// least upper bound, `Public` identity, and `Sensitive` absorption.
pub proof fn verify_sensitivity_lattice_monotonic(
    a: SensitivityLabel,
    b: SensitivityLabel,
    c: SensitivityLabel,
)
    ensures
        // Partial order
        spec_sensitivity_le(a, a),
        (spec_sensitivity_le(a, b) && spec_sensitivity_le(b, a)) ==> a == b,
        (spec_sensitivity_le(a, b) && spec_sensitivity_le(b, c)) ==> spec_sensitivity_le(a, c),
        // Monotonicity / upper bound
        spec_sensitivity_le(a, spec_sensitivity_join(a, b)),
        spec_sensitivity_le(b, spec_sensitivity_join(a, b)),
        // Least upper bound
        (spec_sensitivity_le(a, c) && spec_sensitivity_le(b, c))
            ==> spec_sensitivity_le(spec_sensitivity_join(a, b), c),
        // Algebraic semilattice laws
        spec_sensitivity_join(a, b) == spec_sensitivity_join(b, a),
        spec_sensitivity_join(spec_sensitivity_join(a, b), c)
            == spec_sensitivity_join(a, spec_sensitivity_join(b, c)),
        spec_sensitivity_join(a, a) == a,
        // Identity & absorption
        spec_sensitivity_join(SensitivityLabel::Public, a) == a,
        spec_sensitivity_join(SensitivityLabel::Sensitive, a) == SensitivityLabel::Sensitive,
        spec_sensitivity_join(a, SensitivityLabel::Sensitive) == SensitivityLabel::Sensitive,
{
}

// ===========================================================================
// 2. Conservative Top Annotations (`I2` — `mesh-guard/src/descriptor_pin.rs`)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolAnnotations {
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    pub idempotent_hint: Option<bool>,
    pub open_world_hint: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnotationOverrides {
    pub read_only: Option<bool>,
    pub destructive: Option<bool>,
    pub idempotent: Option<bool>,
    pub open_world: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAnnotations {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

/// Top element of the conservatism lattice: `(false, true, false, true)`.
pub open spec fn spec_conservative_top() -> EffectiveAnnotations {
    EffectiveAnnotations {
        read_only: false,
        destructive: true,
        idempotent: false,
        open_world: true,
    }
}

/// `a` is at least as conservative (restrictive) as `b` on every effect axis.
pub open spec fn spec_at_least_as_conservative(
    a: EffectiveAnnotations,
    b: EffectiveAnnotations,
) -> bool {
    (!a.read_only || b.read_only)
        && (a.destructive || !b.destructive)
        && (!a.idempotent || b.idempotent)
        && (a.open_world || !b.open_world)
}

pub open spec fn spec_resolve_conservative(ann: ToolAnnotations) -> EffectiveAnnotations {
    EffectiveAnnotations {
        read_only: match ann.read_only_hint {
            Some(v) => v,
            None => false,
        },
        destructive: match ann.destructive_hint {
            Some(v) => v,
            None => true,
        },
        idempotent: match ann.idempotent_hint {
            Some(v) => v,
            None => false,
        },
        open_world: match ann.open_world_hint {
            Some(v) => v,
            None => true,
        },
    }
}

pub open spec fn spec_apply_overrides(
    base: EffectiveAnnotations,
    ov: AnnotationOverrides,
) -> EffectiveAnnotations {
    EffectiveAnnotations {
        read_only: match ov.read_only {
            Some(v) => v,
            None => base.read_only,
        },
        destructive: match ov.destructive {
            Some(v) => v,
            None => base.destructive,
        },
        idempotent: match ov.idempotent {
            Some(v) => v,
            None => base.idempotent,
        },
        open_world: match ov.open_world {
            Some(v) => v,
            None => base.open_world,
        },
    }
}

impl ToolAnnotations {
    pub fn omitted() -> (a: Self)
        ensures
            a.read_only_hint.is_none(),
            a.destructive_hint.is_none(),
            a.idempotent_hint.is_none(),
            a.open_world_hint.is_none(),
    {
        ToolAnnotations {
            read_only_hint: None,
            destructive_hint: None,
            idempotent_hint: None,
            open_world_hint: None,
        }
    }

    pub fn resolve_conservative(&self) -> (eff: EffectiveAnnotations)
        ensures
            eff == spec_resolve_conservative(*self),
            self.read_only_hint.is_none() ==> !eff.read_only,
            self.destructive_hint.is_none() ==> eff.destructive,
            self.idempotent_hint.is_none() ==> !eff.idempotent,
            self.open_world_hint.is_none() ==> eff.open_world,
    {
        EffectiveAnnotations {
            read_only: match self.read_only_hint {
                Some(v) => v,
                None => false,
            },
            destructive: match self.destructive_hint {
                Some(v) => v,
                None => true,
            },
            idempotent: match self.idempotent_hint {
                Some(v) => v,
                None => false,
            },
            open_world: match self.open_world_hint {
                Some(v) => v,
                None => true,
            },
        }
    }

    pub fn resolve_with_overrides(
        &self,
        overrides: Option<AnnotationOverrides>,
    ) -> (eff: EffectiveAnnotations)
        ensures
            match overrides {
                Some(ov) => eff == spec_apply_overrides(spec_resolve_conservative(*self), ov),
                None => eff == spec_resolve_conservative(*self),
            },
    {
        let base = self.resolve_conservative();
        match overrides {
            Some(ov) => EffectiveAnnotations {
                read_only: match ov.read_only {
                    Some(v) => v,
                    None => base.read_only,
                },
                destructive: match ov.destructive {
                    Some(v) => v,
                    None => base.destructive,
                },
                idempotent: match ov.idempotent {
                    Some(v) => v,
                    None => base.idempotent,
                },
                open_world: match ov.open_world {
                    Some(v) => v,
                    None => base.open_world,
                },
            },
            None => base,
        }
    }
}

/// Top-level theorem (`I2`): Omitted upstream hints resolve to `(false, true, false, true)`
/// (the top element of the conservatism lattice dominating all explicit annotations), and
/// operator `AnnotationOverrides` strictly supersede untrusted upstream hints.
pub fn verify_effective_annotations_conservative_top(
    arbitrary_hints: ToolAnnotations,
    overrides: AnnotationOverrides,
) -> (eff: EffectiveAnnotations)
    ensures
        // Fully omitted hints resolve to exact conservative top (false, true, false, true).
        spec_resolve_conservative(ToolAnnotations {
            read_only_hint: None,
            destructive_hint: None,
            idempotent_hint: None,
            open_world_hint: None,
        }) == (EffectiveAnnotations {
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        }),
        // Conservative top dominates every possible effective annotation.
        spec_at_least_as_conservative(
            spec_conservative_top(),
            spec_resolve_conservative(arbitrary_hints),
        ),
        // Overrides strictly supersede untrusted upstream hints when specified.
        overrides.read_only.is_some() ==> eff.read_only == overrides.read_only.unwrap(),
        overrides.destructive.is_some() ==> eff.destructive == overrides.destructive.unwrap(),
        overrides.idempotent.is_some() ==> eff.idempotent == overrides.idempotent.unwrap(),
        overrides.open_world.is_some() ==> eff.open_world == overrides.open_world.unwrap(),
{
    let _top = ToolAnnotations::omitted().resolve_conservative();
    arbitrary_hints.resolve_with_overrides(Some(overrides))
}

// ===========================================================================
// 3. Lease Checked Spend & Bounded FIFO Nonce Ring (`I4`)
// ===========================================================================

pub const MAX_TRACKED_NONCES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDenial {
    ReplayNonce,
    MaxSpendExceeded,
    SensitiveEgressBlocked,
}

pub open spec fn spec_nonce_contains(ring: Seq<u64>, nonce: u64) -> bool {
    exists|i: int| 0 <= i < ring.len() && (#[trigger] ring[i]) == nonce
}

pub open spec fn spec_nonce_distinct(ring: Seq<u64>) -> bool {
    forall|i: int, j: int|
        0 <= i < ring.len() && 0 <= j < ring.len() && i != j
            ==> (#[trigger] ring[i]) != (#[trigger] ring[j])
}

/// Executable affine session lease model mirroring `SessionLeaseLedger` spend,
/// sensitivity confinement, and bounded FIFO nonce ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseLedgerModel {
    pub cumulative_spend_cents: i64,
    pub max_cumulative_spend_cents: i64,
    pub sensitivity: SensitivityLabel,
    pub enforce_taint_egress_confinement: bool,
    pub nonce_capacity: usize,
    pub nonce_ring: Vec<u64>,
}

impl LeaseLedgerModel {
    pub open spec fn wf(&self) -> bool {
        0 <= self.cumulative_spend_cents
            && (self.max_cumulative_spend_cents >= 0
                ==> self.cumulative_spend_cents <= self.max_cumulative_spend_cents)
            && 1 <= self.nonce_capacity <= MAX_TRACKED_NONCES
            && self.nonce_ring@.len() <= self.nonce_capacity
            && spec_nonce_distinct(self.nonce_ring@)
    }

    pub fn new(
        max_cumulative_spend_cents: i64,
        enforce_taint_egress_confinement: bool,
        nonce_capacity: usize,
    ) -> (m: Self)
        requires
            1 <= nonce_capacity <= MAX_TRACKED_NONCES,
        ensures
            m.wf(),
            m.cumulative_spend_cents == 0,
            m.max_cumulative_spend_cents == max_cumulative_spend_cents,
            m.sensitivity == SensitivityLabel::Public,
            m.nonce_capacity == nonce_capacity,
            m.nonce_ring@.len() == 0,
    {
        LeaseLedgerModel {
            cumulative_spend_cents: 0,
            max_cumulative_spend_cents,
            sensitivity: SensitivityLabel::Public,
            enforce_taint_egress_confinement,
            nonce_capacity,
            nonce_ring: Vec::new(),
        }
    }

    pub fn has_consumed_nonce(&self, nonce: u64) -> (found: bool)
        ensures
            found == spec_nonce_contains(self.nonce_ring@, nonce),
    {
        let n = self.nonce_ring.len();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.nonce_ring@.len(),
                forall|j: int| 0 <= j < i ==> (#[trigger] self.nonce_ring@[j]) != nonce,
            decreases n - i,
        {
            if self.nonce_ring[i] == nonce {
                assert(self.nonce_ring@[i as int] == nonce);
                return true;
            }
            i = i + 1;
        }
        false
    }

    pub fn elevate_sensitivity(&mut self, new_label: SensitivityLabel) -> (res: SensitivityLabel)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            res == spec_sensitivity_join(old(self).sensitivity, new_label),
            final(self).sensitivity == res,
            spec_sensitivity_le(old(self).sensitivity, final(self).sensitivity),
            final(self).cumulative_spend_cents == old(self).cumulative_spend_cents,
            final(self).nonce_ring@ == old(self).nonce_ring@,
    {
        let joined = self.sensitivity.join(new_label);
        self.sensitivity = joined;
        joined
    }

    /// Atomically check nonce replay, non-negative overflow-free spend cap, and
    /// monotonic sensitivity egress confinement before mutating ledger state.
    pub fn reserve(
        &mut self,
        spend_cents: i64,
        open_world: bool,
        declassified_by_policy: bool,
        lease_nonce: Option<u64>,
    ) -> (res: Result<i64, LeaseDenial>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_cumulative_spend_cents == old(self).max_cumulative_spend_cents,
            final(self).nonce_capacity == old(self).nonce_capacity,
            final(self).sensitivity == old(self).sensitivity,
            final(self).nonce_ring@.len() <= final(self).nonce_capacity,
            final(self).nonce_capacity <= MAX_TRACKED_NONCES,
            // Monotonic spend & strict cap enforcement
            old(self).cumulative_spend_cents <= final(self).cumulative_spend_cents,
            final(self).max_cumulative_spend_cents >= 0
                ==> final(self).cumulative_spend_cents <= final(self).max_cumulative_spend_cents,
            // Atomic denial: state completely unchanged on any Err
            res.is_err() ==> *final(self) == *old(self),
            // Non-evicted replay nonce is ALWAYS rejected
            (lease_nonce.is_some()
                && spec_nonce_contains(old(self).nonce_ring@, lease_nonce.unwrap()))
                ==> res == Err(LeaseDenial::ReplayNonce),
            // Exact spend addition on Ok
            match res {
                Ok(new_total) => {
                    spend_cents >= 0
                        && old(self).max_cumulative_spend_cents >= 0
                        && (new_total as int)
                            == (old(self).cumulative_spend_cents as int) + (spend_cents as int)
                        && new_total == final(self).cumulative_spend_cents
                        && new_total <= old(self).max_cumulative_spend_cents
                        && (lease_nonce.is_some()
                            ==> spec_nonce_contains(final(self).nonce_ring@, lease_nonce.unwrap()))
                },
                Err(_) => true,
            },
    {
        // 1. At-most-once nonce replay rejection.
        if let Some(nonce) = lease_nonce {
            if self.has_consumed_nonce(nonce) {
                return Err(LeaseDenial::ReplayNonce);
            }
        }

        // 2. Checked-addition cumulative spend (reject negative spend, overflow, or cap exceedance).
        if spend_cents < 0 || self.max_cumulative_spend_cents < 0 {
            return Err(LeaseDenial::MaxSpendExceeded);
        }
        if spend_cents > i64::MAX - self.cumulative_spend_cents {
            return Err(LeaseDenial::MaxSpendExceeded);
        }
        let next_spend = self.cumulative_spend_cents + spend_cents;
        if next_spend > self.max_cumulative_spend_cents {
            return Err(LeaseDenial::MaxSpendExceeded);
        }

        // 3. Monotonic information-flow confinement check.
        if self.enforce_taint_egress_confinement
            && self.sensitivity.is_sensitive()
            && open_world
            && !declassified_by_policy
        {
            return Err(LeaseDenial::SensitiveEgressBlocked);
        }

        // Commit atomic reservation.
        self.cumulative_spend_cents = next_spend;
        if let Some(nonce) = lease_nonce {
            if self.nonce_ring.len() >= self.nonce_capacity {
                let _evicted = self.nonce_ring.remove(0);
                proof {
                    assert forall|i: int, j: int|
                        0 <= i < self.nonce_ring@.len() && 0 <= j < self.nonce_ring@.len() && i != j
                        implies (#[trigger] self.nonce_ring@[i]) != (#[trigger] self.nonce_ring@[j])
                    by {
                        assert(self.nonce_ring@[i] == old(self).nonce_ring@[i + 1]);
                        assert(self.nonce_ring@[j] == old(self).nonce_ring@[j + 1]);
                    };
                    assert(!spec_nonce_contains(self.nonce_ring@, nonce)) by {
                        if spec_nonce_contains(self.nonce_ring@, nonce) {
                            let idx = choose|i: int| 0 <= i < self.nonce_ring@.len() && self.nonce_ring@[i] == nonce;
                            assert(old(self).nonce_ring@[idx + 1] == nonce);
                        }
                    };
                }
            }
            self.nonce_ring.push(nonce);
            proof {
                let last = (self.nonce_ring@.len() - 1) as int;
                assert(self.nonce_ring@[last] == nonce);
            }
        }
        Ok(next_spend)
    }
}

/// Top-level theorem (`I4`): Cumulative spend never overflows `i64` or exceeds
/// `max_cumulative_spend_cents`, and the bounded FIFO nonce ring (`capacity <= MAX_TRACKED_NONCES`)
/// rejects immediate and non-evicted replays while leaving state unchanged.
pub fn verify_lease_checked_spend_and_nonce_fifo(
    ledger: &mut LeaseLedgerModel,
    spend_cents: i64,
    open_world: bool,
    declassified: bool,
    nonce: u64,
) -> (res: (Result<i64, LeaseDenial>, Result<i64, LeaseDenial>))
    requires
        old(ledger).wf(),
    ensures
        final(ledger).wf(),
        final(ledger).nonce_ring@.len() <= final(ledger).nonce_capacity,
        final(ledger).nonce_capacity <= MAX_TRACKED_NONCES,
        final(ledger).max_cumulative_spend_cents >= 0
            ==> final(ledger).cumulative_spend_cents <= final(ledger).max_cumulative_spend_cents,
        // If the first reservation succeeded with `nonce`, a replay of `nonce` MUST be rejected!
        res.0.is_ok() ==> res.1 == Err(LeaseDenial::ReplayNonce),
{
    let first = ledger.reserve(spend_cents, open_world, declassified, Some(nonce));
    let replay = ledger.reserve(0, false, true, Some(nonce));
    (first, replay)
}

// ===========================================================================
// 4. DMR1 Causal Receipt Journal Torn-Tail Recovery (`I6`)
// ===========================================================================

/// 4-byte `DMR1` magic header (`0x44, 0x4D, 0x52, 0x31`).
pub const DMR1_MAGIC_0: u8 = 0x44;
pub const DMR1_MAGIC_1: u8 = 0x4D;
pub const DMR1_MAGIC_2: u8 = 0x52;
pub const DMR1_MAGIC_3: u8 = 0x31;

/// Strict upper bound (1 MiB) on any single `DMR1` frame payload.
pub const MAX_RECEIPT_FRAME_BYTES: usize = 1_048_576;

/// Size of the `DMR1` BLAKE3 chain-hash trailer per frame (`32` bytes).
pub const DMR1_HASH_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dmr1Error {
    InvalidMagic,
    ZeroLengthNonZeroTail,
    FrameTooLarge,
    SeqOverflow,
    ChainHashMismatch,
}

/// Verified committed frame recovered from a `DMR1` journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dmr1Record {
    pub seq: u64,
    pub payload: Vec<u8>,
    pub chain_tag: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDmr1Journal {
    pub records: Vec<Dmr1Record>,
    pub tip_seq: u64,
    pub tip_chain_tag: u64,
    pub valid_end_offset: usize,
    pub torn_tail_bytes: usize,
}

/// Pure specification of decoding big-endian `u32` from 4 bytes.
pub open spec fn spec_u32_be(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    (((b0 as u32) << 24u32) | ((b1 as u32) << 16u32) | ((b2 as u32) << 8u32) | (b3 as u32))
}

/// Pure specification of encoding `u32` as 4 big-endian bytes.
pub open spec fn spec_u32_to_be(v: u32) -> Seq<u8> {
    seq![
        ((v >> 24u32) & 0xFFu32) as u8,
        ((v >> 16u32) & 0xFFu32) as u8,
        ((v >> 8u32) & 0xFFu32) as u8,
        (v & 0xFFu32) as u8,
    ]
}

/// Pure specification of encoding `u64` as 8 big-endian bytes.
pub open spec fn spec_u64_to_be(v: u64) -> Seq<u8> {
    seq![
        ((v >> 56u64) & 0xFFu64) as u8,
        ((v >> 48u64) & 0xFFu64) as u8,
        ((v >> 40u64) & 0xFFu64) as u8,
        ((v >> 32u64) & 0xFFu64) as u8,
        ((v >> 24u64) & 0xFFu64) as u8,
        ((v >> 16u64) & 0xFFu64) as u8,
        ((v >> 8u64) & 0xFFu64) as u8,
        (v & 0xFFu64) as u8,
    ]
}

/// Pure deterministic fold computing a 64-bit chain commitment over `(prev_tag, seq, payload)`.
pub open spec fn spec_chain_fold(acc: u64, payload: Seq<u8>) -> u64
    decreases payload.len(),
{
    if payload.len() == 0 {
        acc
    } else {
        spec_chain_fold(
            (acc ^ (payload[0] as u64)).wrapping_mul(0x100000001b3u64),
            payload.subrange(1, payload.len() as int),
        )
    }
}

pub open spec fn spec_chain_tag(prev_tag: u64, seq_num: u64, payload: Seq<u8>) -> u64 {
    let seed = (prev_tag ^ seq_num ^ 0xcbf29ce484222325u64).wrapping_mul(0x100000001b3u64);
    spec_chain_fold(seed, payload)
}

/// Pure 32-byte `DMR1` chain-hash trailer encoding `tag` in bytes `0..8` and zero padding `8..32`.
pub open spec fn spec_tag_trailer32(tag: u64) -> Seq<u8> {
    spec_u64_to_be(tag)
        + seq![
            0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        ]
}

/// Pure wire encoding of one `DMR1` frame: `[len: u32 BE][payload][hash: 32 B]`.
pub open spec fn spec_encode_dmr1_frame(payload: Seq<u8>, tag: u64) -> Seq<u8> {
    spec_u32_to_be(payload.len() as u32) + payload + spec_tag_trailer32(tag)
}

pub open spec fn spec_all_zero(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> (#[trigger] s[i]) == 0u8
}

/// Pure spec model of `DMR1` frame scanning loop starting after the 4-byte `DMR1` magic.
pub open spec fn spec_parse_dmr1_frames(
    bytes: Seq<u8>,
    offset: int,
    seq_num: u64,
    prev_tag: u64,
) -> Result<(Seq<(u64, Seq<u8>, u64)>, u64, u64, int, int), Dmr1Error>
    decreases bytes.len() - offset,
{
    if offset < 0 || offset >= bytes.len() {
        Ok((Seq::empty(), seq_num, prev_tag, offset, 0))
    } else {
        let rem = bytes.len() - offset;
        if rem < 4 {
            Ok((Seq::empty(), seq_num, prev_tag, offset, rem))
        } else {
            let len = spec_u32_be(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ) as int;
            if len == 0 {
                if spec_all_zero(bytes.subrange(offset, bytes.len() as int)) {
                    Ok((Seq::empty(), seq_num, prev_tag, offset, rem))
                } else {
                    Err(Dmr1Error::ZeroLengthNonZeroTail)
                }
            } else if len > MAX_RECEIPT_FRAME_BYTES as int {
                Err(Dmr1Error::FrameTooLarge)
            } else {
                let frame_len = 4 + len + DMR1_HASH_BYTES as int;
                if rem < frame_len {
                    Ok((Seq::empty(), seq_num, prev_tag, offset, rem))
                } else if seq_num == u64::MAX {
                    Err(Dmr1Error::SeqOverflow)
                } else {
                    let next_seq = (seq_num + 1) as u64;
                    let payload = bytes.subrange(offset + 4, offset + 4 + len);
                    let stored_trailer = bytes.subrange(offset + 4 + len, offset + frame_len);
                    let expected_tag = spec_chain_tag(prev_tag, next_seq, payload);
                    if stored_trailer != spec_tag_trailer32(expected_tag) {
                        Err(Dmr1Error::ChainHashMismatch)
                    } else {
                        match spec_parse_dmr1_frames(bytes, offset + frame_len, next_seq, expected_tag) {
                            Err(e) => Err(e),
                            Ok((rest_recs, tip_seq, tip_tag, valid_end, torn)) => {
                                Ok((
                                    seq![(next_seq, payload, expected_tag)] + rest_recs,
                                    tip_seq,
                                    tip_tag,
                                    valid_end,
                                    torn,
                                ))
                            },
                        }
                    }
                }
            }
        }
    }
}

/// Predicate: `tail` is an incomplete `DMR1` torn tail (truncated header, zero-filled tail,
/// or partial `[len: u32 BE][incomplete bytes...]` with `1 <= len <= MAX_RECEIPT_FRAME_BYTES`).
pub open spec fn spec_is_dmr1_torn_tail(tail: Seq<u8>) -> bool {
    if tail.len() == 0 {
        true
    } else if tail.len() < 4 {
        true
    } else {
        let len = spec_u32_be(tail[0], tail[1], tail[2], tail[3]) as int;
        if len == 0 {
            spec_all_zero(tail)
        } else {
            len <= MAX_RECEIPT_FRAME_BYTES as int && tail.len() < 4 + len + DMR1_HASH_BYTES as int
        }
    }
}

proof fn lemma_u32_be_roundtrip(v: u32)
    ensures
        spec_u32_be(
            ((v >> 24u32) & 0xFFu32) as u8,
            ((v >> 16u32) & 0xFFu32) as u8,
            ((v >> 8u32) & 0xFFu32) as u8,
            (v & 0xFFu32) as u8,
        ) == v,
{
    assert(
        (((((v >> 24u32) & 0xFFu32) as u8) as u32) << 24u32)
            | (((((v >> 16u32) & 0xFFu32) as u8) as u32) << 16u32)
            | (((((v >> 8u32) & 0xFFu32) as u8) as u32) << 8u32)
            | ((((v & 0xFFu32) as u8) as u32))
            == v
    ) by (bit_vector);
}

/// Core inductive lemma (`I6`): appending any incomplete `DMR1` torn tail `tail` to a clean
/// sequence of committed frames (with `torn == 0` and `valid_end == clean.len()`) preserves
/// the exact committed records, `tip_seq`, `tip_chain_tag`, and `valid_end_offset == clean.len()`,
/// while reporting `torn_tail_bytes == tail.len()`.
pub proof fn lemma_dmr1_frames_torn_tail_idempotent(
    clean: Seq<u8>,
    tail: Seq<u8>,
    offset: int,
    seq_num: u64,
    prev_tag: u64,
)
    requires
        0 <= offset <= clean.len(),
        spec_is_dmr1_torn_tail(tail),
        match spec_parse_dmr1_frames(clean, offset, seq_num, prev_tag) {
            Ok((_recs, _tip_seq, _tip_tag, valid_end, torn)) => {
                valid_end == clean.len() && torn == 0
            },
            Err(_) => false,
        },
    ensures
        ({
            let clean_res = spec_parse_dmr1_frames(clean, offset, seq_num, prev_tag).unwrap();
            spec_parse_dmr1_frames(clean + tail, offset, seq_num, prev_tag) == Ok((
                clean_res.0,
                clean_res.1,
                clean_res.2,
                clean.len() as int,
                tail.len() as int,
            ))
        }),
    decreases clean.len() - offset,
{
    let combined = clean + tail;
    if offset == clean.len() {
        assert(combined.subrange(offset, combined.len() as int) =~= tail);
        if tail.len() == 0 {
            assert(combined.len() == offset);
        } else if tail.len() < 4 {
            assert(combined.len() - offset == tail.len());
        } else {
            assert(combined[offset] == tail[0]);
            assert(combined[offset + 1] == tail[1]);
            assert(combined[offset + 2] == tail[2]);
            assert(combined[offset + 3] == tail[3]);
        }
    } else {
        let rem_clean = clean.len() - offset;
        assert(rem_clean >= 4);
        assert(combined[offset] == clean[offset]);
        assert(combined[offset + 1] == clean[offset + 1]);
        assert(combined[offset + 2] == clean[offset + 2]);
        assert(combined[offset + 3] == clean[offset + 3]);
        let len = spec_u32_be(
            clean[offset],
            clean[offset + 1],
            clean[offset + 2],
            clean[offset + 3],
        ) as int;
        assert(len > 0);
        assert(len <= MAX_RECEIPT_FRAME_BYTES as int);
        let frame_len = 4 + len + DMR1_HASH_BYTES as int;
        assert(rem_clean >= frame_len);
        assert(seq_num < u64::MAX);
        let next_seq = (seq_num + 1) as u64;
        let payload = clean.subrange(offset + 4, offset + 4 + len);
        assert(combined.subrange(offset + 4, offset + 4 + len) =~= payload);
        let trailer = clean.subrange(offset + 4 + len, offset + frame_len);
        assert(combined.subrange(offset + 4 + len, offset + frame_len) =~= trailer);
        let expected_tag = spec_chain_tag(prev_tag, next_seq, payload);
        assert(trailer == spec_tag_trailer32(expected_tag));
        lemma_dmr1_frames_torn_tail_idempotent(
            clean,
            tail,
            offset + frame_len,
            next_seq,
            expected_tag,
        );
    }
}

/// Executable chain commitment matching `spec_chain_tag`.
pub fn compute_dmr1_chain_tag(prev_tag: u64, seq_num: u64, payload: &[u8]) -> (tag: u64)
    ensures
        tag == spec_chain_tag(prev_tag, seq_num, payload@),
{
    let seed = (prev_tag ^ seq_num ^ 0xcbf29ce484222325u64).wrapping_mul(0x100000001b3u64);
    let mut acc = seed;
    let n = payload.len();
    proof {
        assert(payload@.subrange(0, n as int) =~= payload@);
    }
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == payload@.len(),
            spec_chain_fold(acc, payload@.subrange(i as int, n as int))
                == spec_chain_fold(seed, payload@),
        decreases n - i,
    {
        let ghost sub = payload@.subrange(i as int, n as int);
        assert(sub.len() > 0);
        assert(sub[0] == payload@[i as int]);
        assert(sub.subrange(1, sub.len() as int) =~= payload@.subrange((i + 1) as int, n as int));
        acc = (acc ^ (payload[i] as u64)).wrapping_mul(0x100000001b3u64);
        i = i + 1;
    }
    proof {
        assert(payload@.subrange(n as int, n as int) =~= Seq::<u8>::empty());
    }
    acc
}

/// Encode a single `DMR1` frame `[len: u32 BE][payload][trailer: 32 B]`.
pub fn encode_dmr1_frame(payload: &[u8], tag: u64) -> (frame: Vec<u8>)
    requires
        1 <= payload@.len() <= MAX_RECEIPT_FRAME_BYTES,
    ensures
        frame@ == spec_encode_dmr1_frame(payload@, tag),
        frame@.len() == 4 + payload@.len() + DMR1_HASH_BYTES,
{
    let len_u32 = payload.len() as u32;
    let mut out: Vec<u8> = Vec::new();
    out.push(((len_u32 >> 24u32) & 0xFFu32) as u8);
    out.push(((len_u32 >> 16u32) & 0xFFu32) as u8);
    out.push(((len_u32 >> 8u32) & 0xFFu32) as u8);
    out.push((len_u32 & 0xFFu32) as u8);

    let n = payload.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == payload@.len(),
            out@ =~= spec_u32_to_be(len_u32) + payload@.subrange(0, i as int),
        decreases n - i,
    {
        out.push(payload[i]);
        i = i + 1;
    }
    proof {
        assert(payload@.subrange(0, n as int) =~= payload@);
    }

    out.push(((tag >> 56u64) & 0xFFu64) as u8);
    out.push(((tag >> 48u64) & 0xFFu64) as u8);
    out.push(((tag >> 40u64) & 0xFFu64) as u8);
    out.push(((tag >> 32u64) & 0xFFu64) as u8);
    out.push(((tag >> 24u64) & 0xFFu64) as u8);
    out.push(((tag >> 16u64) & 0xFFu64) as u8);
    out.push(((tag >> 8u64) & 0xFFu64) as u8);
    out.push((tag & 0xFFu64) as u8);

    let mut pad: usize = 0;
    while pad < 24
        invariant
            0 <= pad <= 24,
            out@.len() == 4 + n + 8 + pad,
            out@.subrange(0, (4 + n + 8) as int) =~= spec_u32_to_be(len_u32) + payload@ + spec_u64_to_be(tag),
            forall|k: int| (4 + n + 8) <= k < out@.len() ==> out@[k] == 0u8,
        decreases 24 - pad,
    {
        out.push(0u8);
        pad = pad + 1;
    }
    proof {
        let exp = spec_encode_dmr1_frame(payload@, tag);
        let tr = spec_tag_trailer32(tag);
        assert(tr.len() == 32);
        assert(out@.len() == exp.len());
        assert forall|j: int| 0 <= j < out@.len() implies out@[j] == (#[trigger] exp[j]) by {
            if j < 4 + n + 8 {
                assert(out@[j] == (spec_u32_to_be(len_u32) + payload@ + spec_u64_to_be(tag))[j]);
            } else {
                let idx = j - (4 + n);
                assert(8 <= idx < 32);
                assert(tr[idx] == 0u8);
                assert(out@[j] == 0u8);
            }
        };
        assert(out@ =~= exp);
    }
    out
}

fn check_trailer32_eq(bytes: &[u8], start: usize, tag: u64) -> (eq: bool)
    requires
        start + DMR1_HASH_BYTES <= bytes@.len(),
    ensures
        eq == (bytes@.subrange(start as int, (start + DMR1_HASH_BYTES) as int) == spec_tag_trailer32(tag)),
{
    let b0 = ((tag >> 56u64) & 0xFFu64) as u8;
    let b1 = ((tag >> 48u64) & 0xFFu64) as u8;
    let b2 = ((tag >> 40u64) & 0xFFu64) as u8;
    let b3 = ((tag >> 32u64) & 0xFFu64) as u8;
    let b4 = ((tag >> 24u64) & 0xFFu64) as u8;
    let b5 = ((tag >> 16u64) & 0xFFu64) as u8;
    let b6 = ((tag >> 8u64) & 0xFFu64) as u8;
    let b7 = (tag & 0xFFu64) as u8;

    let ghost sub = bytes@.subrange(start as int, (start + DMR1_HASH_BYTES) as int);
    let ghost exp = spec_tag_trailer32(tag);

    proof {
        assert(exp.len() == 32);
        assert(exp[0] == b0);
        assert(exp[1] == b1);
        assert(exp[2] == b2);
        assert(exp[3] == b3);
        assert(exp[4] == b4);
        assert(exp[5] == b5);
        assert(exp[6] == b6);
        assert(exp[7] == b7);
    }

    if bytes[start] != b0 {
        assert(sub[0] != exp[0]);
        return false;
    }
    if bytes[start + 1] != b1 {
        assert(sub[1] != exp[1]);
        return false;
    }
    if bytes[start + 2] != b2 {
        assert(sub[2] != exp[2]);
        return false;
    }
    if bytes[start + 3] != b3 {
        assert(sub[3] != exp[3]);
        return false;
    }
    if bytes[start + 4] != b4 {
        assert(sub[4] != exp[4]);
        return false;
    }
    if bytes[start + 5] != b5 {
        assert(sub[5] != exp[5]);
        return false;
    }
    if bytes[start + 6] != b6 {
        assert(sub[6] != exp[6]);
        return false;
    }
    if bytes[start + 7] != b7 {
        assert(sub[7] != exp[7]);
        return false;
    }

    let mut k: usize = 8;
    while k < 32
        invariant
            8 <= k <= 32,
            start + 32 <= bytes@.len(),
            sub == bytes@.subrange(start as int, (start + 32) as int),
            exp == spec_tag_trailer32(tag),
            forall|j: int| 0 <= j < k ==> sub[j] == exp[j],
        decreases 32 - k,
    {
        if bytes[start + k] != 0u8 {
            assert(exp[k as int] == 0u8);
            assert(sub[k as int] != exp[k as int]);
            return false;
        }
        k = k + 1;
    }
    proof {
        assert(sub =~= exp);
    }
    true
}

fn check_all_zero_from(bytes: &[u8], offset: usize) -> (all_z: bool)
    requires
        offset <= bytes@.len(),
    ensures
        all_z == spec_all_zero(bytes@.subrange(offset as int, bytes@.len() as int)),
{
    let n = bytes.len();
    let mut k: usize = offset;
    while k < n
        invariant
            offset <= k <= n,
            n == bytes@.len(),
            forall|j: int| offset <= j < k ==> (#[trigger] bytes@[j]) == 0u8,
        decreases n - k,
    {
        if bytes[k] != 0u8 {
            proof {
                let tail_sub = bytes@.subrange(offset as int, n as int);
                assert(tail_sub[(k - offset) as int] == bytes@[k as int]);
                assert(tail_sub[(k - offset) as int] != 0u8);
            }
            return false;
        }
        k = k + 1;
    }
    proof {
        let tail_sub = bytes@.subrange(offset as int, n as int);
        assert forall|j: int| 0 <= j < tail_sub.len() implies (#[trigger] tail_sub[j]) == 0u8 by {
            assert(tail_sub[j] == bytes@[offset + j]);
        };
    }
    true
}

/// Executable `DMR1` journal parser & verifier matching `mesh_guard::lease_ledger::parse_and_verify_journal_bytes`.
pub fn parse_dmr1_journal(bytes: &[u8]) -> (res: Result<ParsedDmr1Journal, Dmr1Error>)
    ensures
        bytes@.len() >= 4
            && bytes@[0] == DMR1_MAGIC_0
            && bytes@[1] == DMR1_MAGIC_1
            && bytes@[2] == DMR1_MAGIC_2
            && bytes@[3] == DMR1_MAGIC_3 ==> match spec_parse_dmr1_frames(bytes@, 4, 0, 0) {
                Err(e) => res == Err(e),
                Ok((recs, tip_seq, tip_tag, valid_end, torn)) => {
                    res.is_ok()
                        && res.unwrap().tip_seq == tip_seq
                        && res.unwrap().tip_chain_tag == tip_tag
                        && res.unwrap().valid_end_offset as int == valid_end
                        && res.unwrap().torn_tail_bytes as int == torn
                        && res.unwrap().records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                            == recs
                },
            },
{
    let n = bytes.len();
    if n == 0 {
        return Ok(ParsedDmr1Journal {
            records: Vec::new(),
            tip_seq: 0,
            tip_chain_tag: 0,
            valid_end_offset: 0,
            torn_tail_bytes: 0,
        });
    }
    if n < 4 {
        let mut ok_prefix = true;
        if bytes[0] != DMR1_MAGIC_0 {
            ok_prefix = false;
        }
        if n >= 2 && bytes[1] != DMR1_MAGIC_1 {
            ok_prefix = false;
        }
        if n >= 3 && bytes[2] != DMR1_MAGIC_2 {
            ok_prefix = false;
        }
        if ok_prefix {
            return Ok(ParsedDmr1Journal {
                records: Vec::new(),
                tip_seq: 0,
                tip_chain_tag: 0,
                valid_end_offset: 0,
                torn_tail_bytes: n,
            });
        }
        return Err(Dmr1Error::InvalidMagic);
    }
    if bytes[0] != DMR1_MAGIC_0
        || bytes[1] != DMR1_MAGIC_1
        || bytes[2] != DMR1_MAGIC_2
        || bytes[3] != DMR1_MAGIC_3
    {
        return Err(Dmr1Error::InvalidMagic);
    }

    let mut offset: usize = 4;
    let mut seq_num: u64 = 0;
    let mut chain_tag: u64 = 0;
    let mut records: Vec<Dmr1Record> = Vec::new();
    let mut torn_tail_bytes: usize = 0;

    while offset < n
        invariant_except_break
            torn_tail_bytes == 0,
            match spec_parse_dmr1_frames(bytes@, offset as int, seq_num, chain_tag) {
                Err(e) => spec_parse_dmr1_frames(bytes@, 4, 0, 0) == Err(e),
                Ok((rest_recs, tip_s, tip_t, valid_e, torn)) => {
                    spec_parse_dmr1_frames(bytes@, 4, 0, 0) == Ok((
                        records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag)) + rest_recs,
                        tip_s,
                        tip_t,
                        valid_e,
                        torn,
                    ))
                },
            },
        invariant
            4 <= offset <= n,
            n == bytes@.len(),
        ensures
            spec_parse_dmr1_frames(bytes@, 4, 0, 0) == Ok((
                records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag)),
                seq_num,
                chain_tag,
                offset as int,
                torn_tail_bytes as int,
            )),
        decreases n - offset,
    {
        let rem = n - offset;
        if rem < 4 {
            torn_tail_bytes = rem;
            proof {
                assert(
                    records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                        + Seq::<(u64, Seq<u8>, u64)>::empty()
                        =~= records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                );
            }
            break;
        }
        let b0 = bytes[offset];
        let b1 = bytes[offset + 1];
        let b2 = bytes[offset + 2];
        let b3 = bytes[offset + 3];
        let len_u32: u32 = ((b0 as u32) << 24u32)
            | ((b1 as u32) << 16u32)
            | ((b2 as u32) << 8u32)
            | (b3 as u32);
        let len: usize = len_u32 as usize;

        if len == 0 {
            if check_all_zero_from(bytes, offset) {
                torn_tail_bytes = rem;
                proof {
                    assert(
                        records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                            + Seq::<(u64, Seq<u8>, u64)>::empty()
                            =~= records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                    );
                }
                break;
            }
            return Err(Dmr1Error::ZeroLengthNonZeroTail);
        }

        if len > MAX_RECEIPT_FRAME_BYTES {
            return Err(Dmr1Error::FrameTooLarge);
        }

        let frame_len: usize = 4 + len + DMR1_HASH_BYTES;
        if rem < frame_len {
            torn_tail_bytes = rem;
            proof {
                assert(
                    records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                        + Seq::<(u64, Seq<u8>, u64)>::empty()
                        =~= records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                );
            }
            break;
        }

        if seq_num == u64::MAX {
            return Err(Dmr1Error::SeqOverflow);
        }
        let next_seq = seq_num + 1;

        let mut payload: Vec<u8> = Vec::new();
        let mut p: usize = 0;
        while p < len
            invariant
                0 <= p <= len,
                offset + 4 + len + DMR1_HASH_BYTES <= n,
                n == bytes@.len(),
                payload@ =~= bytes@.subrange((offset + 4) as int, (offset + 4 + p) as int),
            decreases len - p,
        {
            payload.push(bytes[offset + 4 + p]);
            p = p + 1;
        }
        proof {
            assert(payload@ =~= bytes@.subrange((offset + 4) as int, (offset + 4 + len) as int));
        }

        let expected_tag = compute_dmr1_chain_tag(chain_tag, next_seq, payload.as_slice());
        let hash_ok = check_trailer32_eq(bytes, offset + 4 + len, expected_tag);
        if !hash_ok {
            return Err(Dmr1Error::ChainHashMismatch);
        }

        let ghost prev_recs = records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag));
        let ghost rec_tuple = (next_seq, payload@, expected_tag);
        records.push(Dmr1Record {
            seq: next_seq,
            payload,
            chain_tag: expected_tag,
        });
        proof {
            assert(
                records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                    =~= prev_recs + seq![rec_tuple]
            );
            match spec_parse_dmr1_frames(bytes@, (offset + frame_len) as int, next_seq, expected_tag) {
                Err(_) => {},
                Ok((rest_r, _ts, _tt, _ve, _to)) => {
                    assert(prev_recs + (seq![rec_tuple] + rest_r) =~= (prev_recs + seq![rec_tuple]) + rest_r);
                },
            }
        }
        seq_num = next_seq;
        chain_tag = expected_tag;
        offset = offset + frame_len;
        if offset == n {
            proof {
                assert(
                    records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                        + Seq::<(u64, Seq<u8>, u64)>::empty()
                        =~= records@.map(|_i: int, r: Dmr1Record| (r.seq, r.payload@, r.chain_tag))
                );
            }
        }
    }

    Ok(ParsedDmr1Journal {
        records,
        tip_seq: seq_num,
        tip_chain_tag: chain_tag,
        valid_end_offset: offset,
        torn_tail_bytes,
    })
}

/// Top-level theorem (`I6`): Appending any incomplete trailing `DMR1` frame (`tail`) to a
/// clean `DMR1` journal (`clean`) and recovering yields the exact same committed records,
/// `tip_seq`, and `tip_chain_tag` as clean prefix replay, and truncating to `valid_end_offset`
/// recovers `clean` verbatim (strictly idempotent).
pub proof fn verify_dmr1_journal_torn_tail_idempotent(
    clean: Seq<u8>,
    tail: Seq<u8>,
)
    requires
        clean.len() >= 4,
        clean[0] == DMR1_MAGIC_0,
        clean[1] == DMR1_MAGIC_1,
        clean[2] == DMR1_MAGIC_2,
        clean[3] == DMR1_MAGIC_3,
        spec_is_dmr1_torn_tail(tail),
        match spec_parse_dmr1_frames(clean, 4, 0, 0) {
            Ok((_recs, _tip_seq, _tip_tag, valid_end, torn)) => {
                valid_end == clean.len() && torn == 0
            },
            Err(_) => false,
        },
    ensures
        ({
            let combined = clean + tail;
            let clean_res = spec_parse_dmr1_frames(clean, 4, 0, 0).unwrap();
            let torn_res = spec_parse_dmr1_frames(combined, 4, 0, 0);
            torn_res == Ok((
                clean_res.0,
                clean_res.1,
                clean_res.2,
                clean.len() as int,
                tail.len() as int,
            ))
                && combined.subrange(0, clean.len() as int) == clean
        }),
{
    lemma_dmr1_frames_torn_tail_idempotent(clean, tail, 4, 0, 0);
    assert((clean + tail).subrange(0, clean.len() as int) =~= clean);
}

// ===========================================================================
// 5. Behavioral Continuity Cyclic Thrash Soundness (`I7`)
//    Aligned 100% with `crates/mesh-guard/src/continuity_guard.rs` (`w1-guard-i7`)
// ===========================================================================

pub const CONTINUITY_RING_CAPACITY: usize = 16;
pub const MAX_THRASH_PERIOD_K: u8 = 4;

/// Canonical invocation fingerprint tracked in the `I7` continuity ring,
/// mirroring `mesh_guard::continuity_guard::InvocationFingerprint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvocationFingerprint {
    pub tool_cid: u64,
    pub args_cid: u64,
    pub state_progress_digest: Option<u64>,
    pub mutates_world: bool,
}

/// Verdict emitted by [`CyclicThrashDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuityVerdict {
    CausalProgress,
    CyclicThrash { period_k: u8, cycle_count: u8 },
}

/// Post-append virtual window `W` of length `L = min(ring.len() + 1, 16)` formed by
/// appending `candidate` to `ring` (evicting `ring[0]` if `ring.len() == 16`).
pub open spec fn spec_virtual_window(
    ring: Seq<InvocationFingerprint>,
    candidate: InvocationFingerprint,
) -> Seq<InvocationFingerprint> {
    if ring.len() < CONTINUITY_RING_CAPACITY {
        ring.push(candidate)
    } else {
        ring.subrange(1, ring.len() as int).push(candidate)
    }
}

/// Single-index zero-sink periodic step predicate (`!w[i].mutates_world && !w[i-k].mutates_world && w[i] == w[i-k]`).
/// Named spec predicate avoids SMT matching loops between `w[i]` and `w[i - k]`.
pub open spec fn spec_window_step_match(
    w: Seq<InvocationFingerprint>,
    i: int,
    k: int,
) -> bool {
    !w[i].mutates_world && !w[i - k].mutates_world && w[i] == w[i - k]
}

/// Pure spec predicate matching `w1-guard-i7`'s exact biconditional invariant:
/// On post-append window `W` of length `L = W.len()`:
/// `min_repeats >= 1`, `1 <= k <= 4`, `L >= (min_repeats + 1) * k`, and for all
/// `i in (L - min_repeats * k)..L`, `!W[i].mutates_world && !W[i - k].mutates_world && W[i] == W[i - k]`.
pub open spec fn spec_is_periodic_zero_sink(
    w: Seq<InvocationFingerprint>,
    k: int,
    min_repeats: int,
) -> bool {
    1 <= k <= MAX_THRASH_PERIOD_K as int
        && min_repeats >= 1
        && w.len() >= (min_repeats + 1) * k
        && (forall|i: int|
            (w.len() - min_repeats * k) <= i < w.len()
                ==> #[trigger] spec_window_step_match(w, i, k))
}

/// Pure spec predicate: some period `k in 1..=4` exhibits zero-sink cyclic thrash
/// on the post-append virtual window `W(ring, candidate)`.
pub open spec fn spec_has_cyclic_thrash(
    ring: Seq<InvocationFingerprint>,
    candidate: InvocationFingerprint,
    min_repeats: int,
) -> bool {
    min_repeats >= 1
        && !candidate.mutates_world
        && (exists|k: int|
            1 <= k <= MAX_THRASH_PERIOD_K as int
                && spec_is_periodic_zero_sink(spec_virtual_window(ring, candidate), k, min_repeats))
}

/// Bounded ring detector for Invariant `I7` (zero-sink periodic tool-call thrash quarantine),
/// aligned 100% with `crates/mesh-guard/src/continuity_guard.rs::CyclicThrashDetector`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CyclicThrashDetector {
    pub ring: Vec<InvocationFingerprint>,
    pub min_repeats: u8,
}

proof fn lemma_cycle_count_bounds(
    matched_tail: usize,
    rep_usize: usize,
    k_usize: usize,
    win_len: usize,
)
    requires
        1 <= k_usize <= 4,
        1 <= rep_usize < CONTINUITY_RING_CAPACITY,
        win_len <= CONTINUITY_RING_CAPACITY,
        matched_tail >= rep_usize * k_usize,
        matched_tail <= win_len - k_usize,
    ensures
        (matched_tail / k_usize) + 1 >= rep_usize + 1,
        (matched_tail / k_usize) + 1 <= win_len,
{
    assert(matched_tail / k_usize >= rep_usize) by (nonlinear_arith)
        requires
            matched_tail >= rep_usize * k_usize,
            1 <= k_usize <= 4,
    ;
    assert((matched_tail / k_usize) + 1 <= win_len) by (nonlinear_arith)
        requires
            matched_tail <= win_len - k_usize,
            1 <= k_usize <= 4,
            win_len <= 16,
    ;
}

fn compute_cycle_count(
    matched_tail: usize,
    rep_usize: usize,
    k_usize: usize,
    win_len: usize,
) -> (c: u8)
    requires
        1 <= k_usize <= 4,
        1 <= rep_usize < CONTINUITY_RING_CAPACITY,
        win_len <= CONTINUITY_RING_CAPACITY,
        matched_tail >= rep_usize * k_usize,
        matched_tail <= win_len - k_usize,
    ensures
        c >= (rep_usize + 1) as u8,
        c <= win_len as u8,
{
    proof {
        lemma_cycle_count_bounds(matched_tail, rep_usize, k_usize, win_len);
    }
    ((matched_tail / k_usize) + 1) as u8
}

impl CyclicThrashDetector {
    pub open spec fn wf(&self) -> bool {
        self.ring@.len() <= CONTINUITY_RING_CAPACITY
    }

    pub fn new(min_repeats: u8) -> (d: Self)
        ensures
            d.wf(),
            d.ring@.len() == 0,
            d.min_repeats == min_repeats,
    {
        CyclicThrashDetector {
            ring: Vec::new(),
            min_repeats,
        }
    }

    /// Pure virtual window accessor: reads element `idx` of `spec_virtual_window(self.ring@, candidate)`.
    fn virtual_get(&self, candidate: InvocationFingerprint, idx: usize) -> (fp: InvocationFingerprint)
        requires
            self.wf(),
            idx < spec_virtual_window(self.ring@, candidate).len(),
        ensures
            fp == spec_virtual_window(self.ring@, candidate)[idx as int],
    {
        let rlen = self.ring.len();
        if rlen < CONTINUITY_RING_CAPACITY {
            if idx < rlen {
                self.ring[idx]
            } else {
                candidate
            }
        } else if idx + 1 < CONTINUITY_RING_CAPACITY {
            self.ring[idx + 1]
        } else {
            candidate
        }
    }

    /// Check period `k` on the post-append virtual window `W(self.ring@, candidate)`.
    /// Returns `Some(cycle_count)` iff `spec_is_periodic_zero_sink(W, k, min_repeats)` holds.
    fn check_period_on_window(&self, candidate: InvocationFingerprint, k: u8) -> (cycles: Option<u8>)
        requires
            self.wf(),
            self.min_repeats >= 1,
            1 <= k <= MAX_THRASH_PERIOD_K,
        ensures
            cycles.is_some()
                <==> spec_is_periodic_zero_sink(
                    spec_virtual_window(self.ring@, candidate),
                    k as int,
                    self.min_repeats as int,
                ),
            match cycles {
                Some(c) => c >= self.min_repeats + 1 && c <= CONTINUITY_RING_CAPACITY as u8,
                None => true,
            },
    {
        let ghost w = spec_virtual_window(self.ring@, candidate);
        let rlen = self.ring.len();
        let win_len: usize = if rlen < CONTINUITY_RING_CAPACITY {
            rlen + 1
        } else {
            CONTINUITY_RING_CAPACITY
        };
        assert(win_len == w.len());

        let k_usize = k as usize;
        let rep_usize = self.min_repeats as usize;
        if rep_usize >= CONTINUITY_RING_CAPACITY {
            assert(win_len < (rep_usize + 1) * k_usize) by (nonlinear_arith)
                requires
                    win_len <= 16,
                    rep_usize >= 16,
                    1 <= k_usize <= 4,
            ;
            return None;
        }
        assert((rep_usize + 1) * k_usize <= 64 && rep_usize * k_usize <= 64) by (nonlinear_arith)
            requires
                1 <= rep_usize < 16,
                1 <= k_usize <= 4,
        ;
        let required_len: usize = (rep_usize + 1) * k_usize;
        if win_len < required_len {
            return None;
        }
        let min_tail: usize = rep_usize * k_usize;
        assert(min_tail + k_usize == required_len && min_tail >= k_usize) by (nonlinear_arith)
            requires
                1 <= rep_usize < 16,
                1 <= k_usize <= 4,
                min_tail == rep_usize * k_usize,
                required_len == (rep_usize + 1) * k_usize,
        ;
        assert(win_len >= k_usize + k_usize);
        assert(win_len - 1 >= k_usize);

        // Count matched tail backward from `win_len - 1` down to `k_usize`.
        let mut matched_tail: usize = 0;
        let mut idx: usize = win_len - 1;
        while idx >= k_usize
            invariant
                k_usize <= idx < win_len,
                w == spec_virtual_window(self.ring@, candidate),
                win_len == w.len(),
                win_len <= CONTINUITY_RING_CAPACITY,
                1 <= k_usize <= 4,
                k_usize == k as usize,
                rep_usize == self.min_repeats as usize,
                1 <= rep_usize < 16,
                min_tail == rep_usize * k_usize,
                required_len == (rep_usize + 1) * k_usize,
                min_tail + k_usize == required_len,
                win_len >= required_len,
                self.wf(),
                matched_tail == (win_len - 1) - idx,
                forall|j: int|
                    (idx as int) < j < win_len
                        ==> #[trigger] spec_window_step_match(w, j, k_usize as int),
            decreases idx,
        {
            let cur = self.virtual_get(candidate, idx);
            let prev = self.virtual_get(candidate, idx - k_usize);
            if !cur.mutates_world
                && !prev.mutates_world
                && cur.tool_cid == prev.tool_cid
                && cur.args_cid == prev.args_cid
                && cur.state_progress_digest == prev.state_progress_digest
            {
                assert(spec_window_step_match(w, idx as int, k_usize as int));
                matched_tail = matched_tail + 1;
                if idx == k_usize {
                    proof {
                        assert(matched_tail == win_len - k_usize);
                        assert(matched_tail >= min_tail);
                        assert forall|j: int|
                            (win_len - min_tail) <= j < win_len
                            implies #[trigger] spec_window_step_match(w, j, k_usize as int)
                        by {
                            if j == k_usize as int {
                                assert(spec_window_step_match(w, idx as int, k_usize as int));
                            } else {
                                assert(j > idx as int);
                            }
                        };
                    }
                    let c = compute_cycle_count(matched_tail, rep_usize, k_usize, win_len);
                    return Some(c);
                }
                idx = idx - 1;
            } else {
                assert(!spec_window_step_match(w, idx as int, k_usize as int));
                if matched_tail >= min_tail {
                    proof {
                        assert(matched_tail <= win_len - k_usize);
                        assert(win_len - min_tail > idx);
                        assert forall|j: int|
                            (win_len - min_tail) <= j < win_len
                            implies #[trigger] spec_window_step_match(w, j, k_usize as int)
                        by {
                            assert(j > idx as int);
                        };
                    }
                    let c = compute_cycle_count(matched_tail, rep_usize, k_usize, win_len);
                    return Some(c);
                } else {
                    proof {
                        assert(idx >= win_len - min_tail);
                        assert(!spec_window_step_match(w, idx as int, k_usize as int));
                        assert(!spec_is_periodic_zero_sink(w, k as int, self.min_repeats as int));
                    }
                    return None;
                }
            }
        }
        assert(false);
        None
    }

    /// Pure non-mutating check against a candidate invocation fingerprint.
    pub fn check(&self, candidate: InvocationFingerprint) -> (verdict: ContinuityVerdict)
        requires
            self.wf(),
        ensures
            match verdict {
                ContinuityVerdict::CyclicThrash { period_k, cycle_count } => {
                    1 <= period_k <= MAX_THRASH_PERIOD_K
                        && self.min_repeats >= 1
                        && !candidate.mutates_world
                        && cycle_count >= self.min_repeats + 1
                        && spec_is_periodic_zero_sink(
                            spec_virtual_window(self.ring@, candidate),
                            period_k as int,
                            self.min_repeats as int,
                        )
                        && (forall|p: int|
                            1 <= p < period_k as int
                                ==> !spec_is_periodic_zero_sink(
                                    spec_virtual_window(self.ring@, candidate),
                                    p,
                                    self.min_repeats as int,
                                ))
                        && spec_has_cyclic_thrash(self.ring@, candidate, self.min_repeats as int)
                },
                ContinuityVerdict::CausalProgress => {
                    !spec_has_cyclic_thrash(self.ring@, candidate, self.min_repeats as int)
                },
            },
    {
        if self.min_repeats == 0 || candidate.mutates_world {
            return ContinuityVerdict::CausalProgress;
        }
        let mut k: u8 = 1;
        while k <= MAX_THRASH_PERIOD_K
            invariant
                1 <= k <= MAX_THRASH_PERIOD_K + 1,
                self.wf(),
                self.min_repeats >= 1,
                !candidate.mutates_world,
                forall|p: int|
                    1 <= p < k as int
                        ==> !spec_is_periodic_zero_sink(
                            spec_virtual_window(self.ring@, candidate),
                            p,
                            self.min_repeats as int,
                        ),
            decreases (MAX_THRASH_PERIOD_K + 1) - k,
        {
            if let Some(cycle_count) = self.check_period_on_window(candidate, k) {
                return ContinuityVerdict::CyclicThrash {
                    period_k: k,
                    cycle_count,
                };
            }
            k = k + 1;
        }
        ContinuityVerdict::CausalProgress
    }

    /// Record a fingerprint into the bounded ring (FIFO evicting at capacity 16).
    pub fn record(&mut self, fp: InvocationFingerprint)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).min_repeats == old(self).min_repeats,
            final(self).ring@ == spec_virtual_window(old(self).ring@, fp),
    {
        if self.ring.len() >= CONTINUITY_RING_CAPACITY {
            let _evicted = self.ring.remove(0);
        }
        self.ring.push(fp);
        proof {
            assert(self.ring@ =~= spec_virtual_window(old(self).ring@, fp));
        }
    }

    /// Evaluate `check(fp)` and commit `fp` to the ring **iff** the verdict is `CausalProgress`.
    pub fn observe(&mut self, fp: InvocationFingerprint) -> (verdict: ContinuityVerdict)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).min_repeats == old(self).min_repeats,
            final(self).ring@.len() <= CONTINUITY_RING_CAPACITY,
            match verdict {
                ContinuityVerdict::CyclicThrash { period_k, cycle_count } => {
                    1 <= period_k <= MAX_THRASH_PERIOD_K
                        && old(self).min_repeats >= 1
                        && !fp.mutates_world
                        && cycle_count >= old(self).min_repeats + 1
                        && spec_is_periodic_zero_sink(
                            spec_virtual_window(old(self).ring@, fp),
                            period_k as int,
                            old(self).min_repeats as int,
                        )
                        && spec_has_cyclic_thrash(old(self).ring@, fp, old(self).min_repeats as int)
                        && final(self).ring@ == old(self).ring@
                },
                ContinuityVerdict::CausalProgress => {
                    !spec_has_cyclic_thrash(old(self).ring@, fp, old(self).min_repeats as int)
                        && final(self).ring@ == spec_virtual_window(old(self).ring@, fp)
                },
            },
    {
        let verdict = self.check(fp);
        match verdict {
            ContinuityVerdict::CausalProgress => {
                self.record(fp);
            },
            ContinuityVerdict::CyclicThrash { .. } => {},
        }
        verdict
    }
}

/// Top-level theorem (`I7`): `CyclicThrashDetector::observe` flags `CyclicThrash` **iff**
/// periodic zero-sink repetition `F_t == F_{t-k}` holds across the configured window for
/// some `k in 1..=4`, and commits to the ring iff `CausalProgress`.
pub fn verify_continuity_cyclic_thrash_soundness(
    detector: &mut CyclicThrashDetector,
    fp: InvocationFingerprint,
) -> (verdict: ContinuityVerdict)
    requires
        old(detector).wf(),
    ensures
        final(detector).wf(),
        final(detector).ring@.len() <= CONTINUITY_RING_CAPACITY,
        (match verdict {
            ContinuityVerdict::CyclicThrash { .. } => true,
            ContinuityVerdict::CausalProgress => false,
        }) <==> spec_has_cyclic_thrash(old(detector).ring@, fp, old(detector).min_repeats as int),
{
    detector.observe(fp)
}

} // verus!
