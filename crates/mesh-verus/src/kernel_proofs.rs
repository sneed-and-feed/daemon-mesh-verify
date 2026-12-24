#![forbid(unsafe_code)]
//! Unbounded Verus proofs for `valid_chain`, `admit_high_tier_guards`, and
//! `valid_root_transition`, mirroring `crates/sim-core/src/kernel.rs` and `types.rs`.
//!
//! Proves directly on executable Rust over unbounded `Vec`/`Seq` lengths:
//! 1. Revocation fail-closed: for arbitrary chain length `N` and arbitrary revocation set size `M`,
//!    if `revoked_cids` contains any `d.cid` in `chain`, then `valid_chain` is `false` and
//!    `admit_high_tier_guards` returns `Decision::Deny(_)`.
//! 2. Monotonic scope attenuation across arbitrary delegation chain depth `N`:
//!    `valid_chain(chain) ==> leaf_scope ⊆ root_scope` (and `required_scope ⊆ root_scope`),
//!    as well as monotonic validity window (`root.not_before <= leaf.not_before <= now <= leaf.expiry <= root.expiry`).
//! 3. Root equivocation freeze: `root_equivocated ==> admit_high_tier_guards == Decision::Deny(_)`.
//! 4. Root transition invariants: every accepted `valid_root_transition` guarantees a non-zero
//!    successor commitment (`new_manifest.successor_commitment != Hash256::zero()`) and a
//!    strictly increasing root epoch (`new_manifest.epoch == prev.epoch + 1 > prev.epoch`)
//!    with overflow-free arithmetic.

use vstd::prelude::*;

verus! {

// ===========================================================================
// Domain Types mirroring `crates/sim-core/src/types.rs`
// ===========================================================================

/// Full 256-bit cryptographic hash digest represented as 4 big-endian `u64` limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hash256 {
    pub l0: u64,
    pub l1: u64,
    pub l2: u64,
    pub l3: u64,
}

impl Hash256 {
    /// Spec representation of the all-zero 256-bit sentinel hash.
    pub open spec fn spec_zero() -> Hash256 {
        Hash256 {
            l0: 0,
            l1: 0,
            l2: 0,
            l3: 0,
        }
    }

    /// Construct the all-zero 256-bit sentinel hash.
    pub fn zero() -> (h: Hash256)
        ensures
            h == Hash256::spec_zero(),
    {
        Hash256 {
            l0: 0,
            l1: 0,
            l2: 0,
            l3: 0,
        }
    }

    /// Return `true` iff all 256 bits are zero.
    pub fn is_zero(&self) -> (z: bool)
        ensures
            z <==> (*self == Hash256::spec_zero()),
    {
        self.l0 == 0 && self.l1 == 0 && self.l2 == 0 && self.l3 == 0
    }

    /// Verified structural equality for 256-bit hashes.
    pub fn eq_hash(&self, other: Hash256) -> (eq: bool)
        ensures
            eq <==> (*self == other),
    {
        self.l0 == other.l0 && self.l1 == other.l1 && self.l2 == other.l2 && self.l3 == other.l3
    }
}

/// Verified structural equality for `Option<Hash256>`.
pub fn eq_opt_hash(a: Option<Hash256>, b: Option<Hash256>) -> (eq: bool)
    ensures
        eq <==> (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.eq_hash(y),
        _ => false,
    }
}

/// Capability entry pairing an action identifier with a 64-bit resource bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeEntry {
    pub action: u64,
    pub resource_mask: u64,
}

/// Security tier of an intent request mirroring `sim_core::types::Tier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Low,
    Medium,
    High,
}

/// Canonical authorization denial reasons mirroring `sim_core::types::DenyReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    InvalidSignature,
    EmptyOrMalformedChain,
    CyclicChain,
    ChainDepthExceeded,
    ExpiredDelegation,
    NotYetValid,
    ScopeEscalation,
    RevokedCid,
    RevokedIssuer,
    RevokedWitness,
    EquivocatingActor,
    InsufficientWitnessQuorum,
    WitnessOutOfRange,
    WitnessStale,
    MissingCausalAnchor,
    MissingUserPresence,
    InvalidUserPresence,
    StaleUserPresence,
    PolicyForbid,
    RootEpochRollback,
    RootEquivocation,
    RecoveryPending,
    StaleRootManifest,
}

/// Total authorization decision mirroring `sim_core::types::Decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Permit,
    Deny(DenyReason),
}

/// UCAN 1.0 attenuated delegation link (chains are ordered root-to-leaf).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    pub cid: Hash256,
    pub issuer: u64,
    pub audience: u64,
    pub scope: Vec<ScopeEntry>,
    pub not_before: u64,
    pub expiry: u64,
    pub parent_cid: Option<Hash256>,
    pub sig_signer: u64,
    pub sig_verified: bool,
}

/// Local daemon verification state relevant to delegation chains and high-tier guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelState {
    pub local_clock: u64,
    pub revoked_cids: Vec<Hash256>,
    pub revoked_dids: Vec<u64>,
    pub equivocators: Vec<u64>,
    pub max_chain_depth: u64,
    pub quorum_k: u64,
    pub active_root_epoch: u64,
    pub root_equivocated: bool,
    pub recovery_pending: bool,
    pub recovery_start_epoch: u64,
    pub recovery_delay_epochs: u64,
    pub current_checkpoint_epoch: u64,
}

/// High-tier intent request evaluated by `admit_high_tier_guards`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighTierRequest {
    pub invoker: u64,
    pub required_scope: Vec<ScopeEntry>,
    pub now: u64,
    pub chain: Vec<Delegation>,
    pub causal_anchor_resolved: bool,
    pub qualified_witness_count: u64,
    pub witness_guard_error: Option<DenyReason>,
    pub presence_guard_error: Option<DenyReason>,
    pub policy_forbid_flag: bool,
    pub intent_root_epoch: u64,
    pub manifest_epoch: u64,
}

/// Guardian class enforcing mixed `Human` + `Device` recovery quorums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianClass {
    Human,
    Device,
}

/// Verified structural equality for `GuardianClass`.
pub fn eq_gclass(a: GuardianClass, b: GuardianClass) -> (eq: bool)
    ensures
        eq <==> (a == b),
{
    match (a, b) {
        (GuardianClass::Human, GuardianClass::Human) => true,
        (GuardianClass::Device, GuardianClass::Device) => true,
        _ => false,
    }
}

/// Enrolled recovery guardian entry pairing a guardian DID with its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardianEntry {
    pub did: u64,
    pub gclass: GuardianClass,
}

/// Signed owner-root manifest pinning the active root key, mandatory non-zero
/// successor commitment, enrolled guardian set, and checkpoint-based recovery parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootManifest {
    pub epoch: u64,
    pub root_did: u64,
    pub manifest_hash: Hash256,
    pub prev_manifest_hash: Option<Hash256>,
    pub successor_commitment: Hash256,
    pub guardians: Vec<GuardianEntry>,
    pub guardian_threshold: u64,
    pub recovery_delay_epochs: u64,
    pub veto_cooldown_epochs: u64,
    pub sig_signer: u64,
    pub sig_verified: bool,
}

/// Signed guardian approval binding a guardian DID to a target recovery manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardianApproval {
    pub guardian: u64,
    pub target_epoch: u64,
    pub target_manifest_hash: Hash256,
    pub sig_signer: u64,
    pub sig_verified: bool,
}

/// Owner-root rotation transition mirroring `sim_core::types::RootTransition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootTransition {
    SuccessorReveal {
        prev_epoch: u64,
        new_manifest: RootManifest,
        revealed_key: u64,
        revealed_key_commitment: Hash256,
        prev_root_sig_signer: u64,
        prev_root_sig_verified: bool,
    },
    GuardianRecovery {
        prev_epoch: u64,
        new_manifest: RootManifest,
        approvals: Vec<GuardianApproval>,
        initiated_at_epoch: u64,
        completed_at_epoch: u64,
        vetoed: bool,
    },
}

// ===========================================================================
// Specifications and Algebraic Lemmas
// ===========================================================================

/// Entry `child` is attenuated by `parent` iff actions match and every resource bit
/// in `child.resource_mask` is permitted by `parent.resource_mask`.
pub open spec fn spec_scope_entry_sub(child: ScopeEntry, parent: ScopeEntry) -> bool {
    child.action == parent.action && ((child.resource_mask & parent.resource_mask) == child.resource_mask)
}

/// Spec helper: `parent` contains an entry covering `entry`.
pub open spec fn spec_scope_covers(entry: ScopeEntry, parent: Seq<ScopeEntry>) -> bool {
    exists|j: int| 0 <= j < parent.len() && spec_scope_entry_sub(entry, #[trigger] parent[j])
}

/// Decidable capability attenuation relation mirroring `sim_core::types::scope_sub`.
pub open spec fn spec_scope_sub(child: Seq<ScopeEntry>, parent: Seq<ScopeEntry>) -> bool {
    forall|i: int| 0 <= i < child.len() ==> spec_scope_covers(#[trigger] child[i], parent)
}

/// Spec helper: `s` contains `target` (for `Hash256`).
pub open spec fn spec_contains_hash(s: Seq<Hash256>, target: Hash256) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == target
}

/// Spec helper: `s` contains `target` (for `u64`).
pub open spec fn spec_contains_u64(s: Seq<u64>, target: u64) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]) == target
}

/// Spec predicate: chain has adjacent scope attenuation at every link and leaf covers `required_scope`.
pub open spec fn spec_chain_scope_valid(chain: Seq<Delegation>, required_scope: Seq<ScopeEntry>) -> bool {
    chain.len() >= 1
        && (forall|i: int|
            0 <= i < chain.len() - 1 ==> spec_scope_sub(
                chain[i + 1].scope@,
                (#[trigger] chain[i]).scope@,
            ))
        && spec_scope_sub(required_scope, chain[chain.len() - 1].scope@)
}

/// Spec predicate: recovery challenge window is currently active and unelapsed.
pub open spec fn spec_recovery_window_active(st: KernelState) -> bool {
    st.recovery_pending
        && (st.current_checkpoint_epoch < st.recovery_start_epoch
            || (st.current_checkpoint_epoch - st.recovery_start_epoch) < st.recovery_delay_epochs)
}

/// Spec accessor for the target manifest of a `RootTransition`.
pub open spec fn spec_target_manifest(tr: RootTransition) -> RootManifest {
    match tr {
        RootTransition::SuccessorReveal { new_manifest, .. } => new_manifest,
        RootTransition::GuardianRecovery { new_manifest, .. } => new_manifest,
    }
}

/// Bitwise transitivity of `spec_scope_entry_sub` (discharged in QF_BV).
proof fn lemma_scope_entry_sub_transitive(a: ScopeEntry, b: ScopeEntry, c: ScopeEntry)
    requires
        spec_scope_entry_sub(a, b),
        spec_scope_entry_sub(b, c),
    ensures
        spec_scope_entry_sub(a, c),
{
    let am = a.resource_mask;
    let bm = b.resource_mask;
    let cm = c.resource_mask;
    assert((am & cm) == am) by (bit_vector)
        requires
            (am & bm) == am,
            (bm & cm) == bm,
    ;
}

/// Transitivity of `spec_scope_sub` over unbounded scope sequences.
proof fn lemma_scope_sub_transitive(
    a: Seq<ScopeEntry>,
    b: Seq<ScopeEntry>,
    c: Seq<ScopeEntry>,
)
    requires
        spec_scope_sub(a, b),
        spec_scope_sub(b, c),
    ensures
        spec_scope_sub(a, c),
{
    assert forall|i: int| 0 <= i < a.len() implies spec_scope_covers(#[trigger] a[i], c) by {
        assert(spec_scope_covers(a[i], b));
        let j = choose|j: int| 0 <= j < b.len() && spec_scope_entry_sub(a[i], #[trigger] b[j]);
        assert(spec_scope_covers(b[j], c));
        let k = choose|k: int| 0 <= k < c.len() && spec_scope_entry_sub(b[j], #[trigger] c[k]);
        lemma_scope_entry_sub_transitive(a[i], b[j], c[k]);
        assert(spec_scope_entry_sub(a[i], c[k]));
    };
}

/// Inductive proof of monotonic scope attenuation across arbitrary chain depth `N`:
/// if every adjacent link attenuates (`chain[i+1].scope ⊆ chain[i].scope`), then
/// for ALL `0 <= lo <= hi < chain.len()`, `chain[hi].scope ⊆ chain[lo].scope`.
pub proof fn lemma_chain_scope_attenuation_unbounded(
    chain: Seq<Delegation>,
    lo: int,
    hi: int,
)
    requires
        0 <= lo <= hi < chain.len(),
        forall|i: int|
            0 <= i < chain.len() - 1 ==> spec_scope_sub(
                chain[i + 1].scope@,
                (#[trigger] chain[i]).scope@,
            ),
    ensures
        spec_scope_sub(chain[hi].scope@, chain[lo].scope@),
    decreases hi - lo,
{
    if lo == hi {
        assert forall|k: int| 0 <= k < chain[lo].scope@.len() implies spec_scope_covers(
            #[trigger] chain[lo].scope@[k],
            chain[lo].scope@,
        ) by {
            let m = chain[lo].scope@[k].resource_mask;
            assert((m & m) == m) by (bit_vector);
            assert(spec_scope_entry_sub(chain[lo].scope@[k], chain[lo].scope@[k]));
        };
    } else {
        lemma_chain_scope_attenuation_unbounded(chain, lo, hi - 1);
        let prev_idx = hi - 1;
        assert(0 <= prev_idx < chain.len() - 1);
        assert(chain[prev_idx].scope@ == chain[hi - 1].scope@);
        assert(spec_scope_sub(chain[prev_idx + 1].scope@, chain[prev_idx].scope@));
        lemma_scope_sub_transitive(chain[hi].scope@, chain[hi - 1].scope@, chain[lo].scope@);
    }
}

/// Inductive proof of monotonic `not_before` and `expiry` across arbitrary chain depth `N`.
pub proof fn lemma_chain_time_monotonic_unbounded(
    chain: Seq<Delegation>,
    lo: int,
    hi: int,
)
    requires
        0 <= lo <= hi < chain.len(),
        forall|i: int| 0 <= i < chain.len() - 1 ==> (#[trigger] chain[i]).not_before <= chain[i + 1].not_before,
        forall|i: int| 0 <= i < chain.len() - 1 ==> chain[i + 1].expiry <= (#[trigger] chain[i]).expiry,
    ensures
        chain[lo].not_before <= chain[hi].not_before,
        chain[hi].expiry <= chain[lo].expiry,
    decreases hi - lo,
{
    if lo < hi {
        lemma_chain_time_monotonic_unbounded(chain, lo, hi - 1);
        let prev_idx = hi - 1;
        assert(0 <= prev_idx < chain.len() - 1);
        assert(chain[prev_idx].not_before <= chain[prev_idx + 1].not_before);
        assert(chain[prev_idx + 1].expiry <= chain[prev_idx].expiry);
    }
}

// ===========================================================================
// Executable Helpers
// ===========================================================================

/// Executable membership test for `Hash256` slices.
pub fn contains_hash(xs: &[Hash256], target: Hash256) -> (found: bool)
    ensures
        found <==> spec_contains_hash(xs@, target),
{
    let mut i: usize = 0;
    while i < xs.len()
        invariant
            0 <= i <= xs@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] xs@[k]) != target,
        decreases xs@.len() - i,
    {
        if xs[i].eq_hash(target) {
            assert(xs@[i as int] == target);
            return true;
        }
        i = i + 1;
    }
    false
}

/// Executable membership test for `u64` slices.
pub fn contains_u64(xs: &[u64], target: u64) -> (found: bool)
    ensures
        found <==> spec_contains_u64(xs@, target),
{
    let mut i: usize = 0;
    while i < xs.len()
        invariant
            0 <= i <= xs@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] xs@[k]) != target,
        decreases xs@.len() - i,
    {
        if xs[i] == target {
            assert(xs@[i as int] == target);
            return true;
        }
        i = i + 1;
    }
    false
}

/// Executable check for `scope_entry_sub`.
pub fn scope_entry_sub(child: ScopeEntry, parent: ScopeEntry) -> (ok: bool)
    ensures
        ok <==> spec_scope_entry_sub(child, parent),
{
    child.action == parent.action && ((child.resource_mask & parent.resource_mask) == child.resource_mask)
}

/// Executable check for `scope_sub` over unbounded scope slices.
pub fn scope_sub(child: &[ScopeEntry], parent: &[ScopeEntry]) -> (ok: bool)
    ensures
        ok <==> spec_scope_sub(child@, parent@),
{
    let mut i: usize = 0;
    while i < child.len()
        invariant
            0 <= i <= child@.len(),
            forall|m: int| 0 <= m < i ==> spec_scope_covers(#[trigger] child@[m], parent@),
        decreases child@.len() - i,
    {
        let c = child[i];
        let mut found = false;
        let mut j: usize = 0;
        while j < parent.len()
            invariant
                0 <= j <= parent@.len(),
                found ==> spec_scope_covers(c, parent@),
                !found ==> forall|k: int|
                    0 <= k < j ==> !spec_scope_entry_sub(c, #[trigger] parent@[k]),
            decreases parent@.len() - j,
        {
            if scope_entry_sub(c, parent[j]) {
                found = true;
                assert(spec_scope_entry_sub(c, parent@[j as int]));
            }
            j = j + 1;
        }
        if !found {
            assert(!spec_scope_covers(child@[i as int], parent@));
            return false;
        }
        i = i + 1;
    }
    true
}

// ===========================================================================
// Part 1: Unbounded Delegation Chain Validation (`validate_chain`, `valid_chain`)
// ===========================================================================

fn chain_well_formed(chain: &[Delegation], invoker: u64) -> (ok: bool)
    ensures
        ok ==> (
            chain@.len() >= 1
                && chain@[0].parent_cid.is_none()
                && chain@[chain@.len() - 1].audience == invoker
                && (forall|i: int|
                    0 <= i < chain@.len() - 1 ==> (
                        chain@[i + 1].parent_cid == Some((#[trigger] chain@[i]).cid)
                            && chain@[i + 1].issuer == chain@[i].audience
                    ))
        ),
{
    if chain.len() == 0 {
        return false;
    }
    if chain[0].parent_cid.is_some() {
        return false;
    }
    if chain[chain.len() - 1].audience != invoker {
        return false;
    }
    let mut i: usize = 0;
    while i + 1 < chain.len()
        invariant
            0 <= i < chain@.len(),
            forall|k: int|
                0 <= k < i ==> (
                    chain@[k + 1].parent_cid == Some((#[trigger] chain@[k]).cid)
                        && chain@[k + 1].issuer == chain@[k].audience
                ),
        decreases chain@.len() - i,
    {
        if !eq_opt_hash(chain[i + 1].parent_cid, Some(chain[i].cid))
            || chain[i + 1].issuer != chain[i].audience
        {
            return false;
        }
        i = i + 1;
    }
    true
}

fn has_duplicate_cids(chain: &[Delegation]) -> (dup: bool)
    ensures
        !dup ==> forall|i: int, j: int|
            0 <= i < j < chain@.len() ==> (#[trigger] chain@[i]).cid != (#[trigger] chain@[j]).cid,
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|a: int, b: int|
                0 <= a < i && a < b < chain@.len() ==> (#[trigger] chain@[a]).cid != (#[trigger] chain@[b]).cid,
        decreases chain@.len() - i,
    {
        let mut j: usize = i + 1;
        while j < chain.len()
            invariant
                0 <= i < chain@.len(),
                i + 1 <= j <= chain@.len(),
                forall|b: int| i < b < j ==> chain@[i as int].cid != (#[trigger] chain@[b]).cid,
            decreases chain@.len() - j,
        {
            if chain[j].cid.eq_hash(chain[i].cid) {
                return true;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    false
}

fn chain_sigs_valid(chain: &[Delegation]) -> (ok: bool)
    ensures
        ok <==> forall|i: int|
            0 <= i < chain@.len() ==> (
                (#[trigger] chain@[i]).sig_signer == chain@[i].issuer && chain@[i].sig_verified
            ),
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|k: int|
                0 <= k < i ==> (
                    (#[trigger] chain@[k]).sig_signer == chain@[k].issuer && chain@[k].sig_verified
                ),
        decreases chain@.len() - i,
    {
        if chain[i].sig_signer != chain[i].issuer || !chain[i].sig_verified {
            assert(!(chain@[i as int].sig_signer == chain@[i as int].issuer
                && chain@[i as int].sig_verified));
            return false;
        }
        i = i + 1;
    }
    true
}

fn chain_has_revoked_cid(chain: &[Delegation], revoked_cids: &[Hash256]) -> (rev: bool)
    ensures
        rev <==> exists|i: int|
            0 <= i < chain@.len() && spec_contains_hash(revoked_cids@, (#[trigger] chain@[i]).cid),
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|k: int|
                0 <= k < i ==> !spec_contains_hash(revoked_cids@, (#[trigger] chain@[k]).cid),
        decreases chain@.len() - i,
    {
        if contains_hash(revoked_cids, chain[i].cid) {
            assert(spec_contains_hash(revoked_cids@, chain@[i as int].cid));
            return true;
        }
        i = i + 1;
    }
    false
}

fn chain_has_did_in_set(chain: &[Delegation], dids: &[u64]) -> (found: bool)
    ensures
        found <==> exists|i: int|
            0 <= i < chain@.len() && spec_contains_u64(dids@, (#[trigger] chain@[i]).issuer),
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|k: int|
                0 <= k < i ==> !spec_contains_u64(dids@, (#[trigger] chain@[k]).issuer),
        decreases chain@.len() - i,
    {
        if contains_u64(dids, chain[i].issuer) {
            assert(spec_contains_u64(dids@, chain@[i as int].issuer));
            return true;
        }
        i = i + 1;
    }
    false
}

fn chain_not_before_valid(chain: &[Delegation], now: u64) -> (ok: bool)
    ensures
        ok <==> (
            (forall|i: int| 0 <= i < chain@.len() ==> (#[trigger] chain@[i]).not_before <= now)
                && (forall|i: int|
                    0 <= i < chain@.len() - 1 ==> (#[trigger] chain@[i]).not_before
                        <= chain@[i + 1].not_before)
        ),
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] chain@[k]).not_before <= now,
        decreases chain@.len() - i,
    {
        if chain[i].not_before > now {
            assert(!(chain@[i as int].not_before <= now));
            return false;
        }
        i = i + 1;
    }
    let mut j: usize = 0;
    while j + 1 < chain.len()
        invariant
            chain@.len() == 0 ==> j == 0,
            chain@.len() > 0 ==> 0 <= j < chain@.len(),
            forall|k: int|
                0 <= k < j ==> (#[trigger] chain@[k]).not_before <= chain@[k + 1].not_before,
        decreases chain@.len() - j,
    {
        if chain[j].not_before > chain[j + 1].not_before {
            assert(!(chain@[j as int].not_before <= chain@[j as int + 1].not_before));
            return false;
        }
        j = j + 1;
    }
    true
}

fn chain_expiry_valid(chain: &[Delegation], now: u64) -> (ok: bool)
    ensures
        ok <==> (
            (forall|i: int| 0 <= i < chain@.len() ==> now <= (#[trigger] chain@[i]).expiry)
                && (forall|i: int|
                    0 <= i < chain@.len() - 1 ==> chain@[i + 1].expiry
                        <= (#[trigger] chain@[i]).expiry)
        ),
{
    let mut i: usize = 0;
    while i < chain.len()
        invariant
            0 <= i <= chain@.len(),
            forall|k: int| 0 <= k < i ==> now <= (#[trigger] chain@[k]).expiry,
        decreases chain@.len() - i,
    {
        if now > chain[i].expiry {
            assert(!(now <= chain@[i as int].expiry));
            return false;
        }
        i = i + 1;
    }
    let mut j: usize = 0;
    while j + 1 < chain.len()
        invariant
            chain@.len() == 0 ==> j == 0,
            chain@.len() > 0 ==> 0 <= j < chain@.len(),
            forall|k: int|
                0 <= k < j ==> chain@[k + 1].expiry <= (#[trigger] chain@[k]).expiry,
        decreases chain@.len() - j,
    {
        if chain[j + 1].expiry > chain[j].expiry {
            assert(!(chain@[j as int + 1].expiry <= chain@[j as int].expiry));
            return false;
        }
        j = j + 1;
    }
    true
}

fn chain_scope_valid(chain: &[Delegation], required_scope: &[ScopeEntry]) -> (ok: bool)
    ensures
        ok <==> spec_chain_scope_valid(chain@, required_scope@),
{
    if chain.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i + 1 < chain.len()
        invariant
            0 <= i < chain@.len(),
            forall|k: int|
                0 <= k < i ==> spec_scope_sub(
                    chain@[k + 1].scope@,
                    (#[trigger] chain@[k]).scope@,
                ),
        decreases chain@.len() - i,
    {
        if !scope_sub(chain[i + 1].scope.as_slice(), chain[i].scope.as_slice()) {
            assert(!spec_scope_sub(chain@[i as int + 1].scope@, chain@[i as int].scope@));
            return false;
        }
        i = i + 1;
    }
    scope_sub(required_scope, chain[chain.len() - 1].scope.as_slice())
}

/// Validates an unbounded root-to-leaf delegation chain following canonical precedence rules 1-10.
pub fn validate_chain(
    st: &KernelState,
    chain: &[Delegation],
    invoker: u64,
    required_scope: &[ScopeEntry],
    now: u64,
) -> (reason: Option<DenyReason>)
    ensures
        // 1. Revocation fail-closed for arbitrary chain length N:
        (exists|i: int|
            0 <= i < chain@.len()
                && spec_contains_hash(st.revoked_cids@, (#[trigger] chain@[i]).cid))
            ==> reason.is_some(),
        // 2. Revoked issuer / equivocator fail-closed:
        (spec_contains_u64(st.revoked_dids@, invoker)
            || exists|i: int|
                0 <= i < chain@.len()
                    && spec_contains_u64(st.revoked_dids@, (#[trigger] chain@[i]).issuer))
            ==> reason.is_some(),
        (spec_contains_u64(st.equivocators@, invoker)
            || exists|i: int|
                0 <= i < chain@.len()
                    && spec_contains_u64(st.equivocators@, (#[trigger] chain@[i]).issuer))
            ==> reason.is_some(),
        // 3. Monotonic scope attenuation & time-window invariants across arbitrary chain depth N:
        reason.is_none() ==> (
            chain@.len() >= 1
                && (chain@.len() as u64) <= st.max_chain_depth
                && spec_scope_sub(chain@[chain@.len() - 1].scope@, chain@[0].scope@)
                && spec_scope_sub(required_scope@, chain@[0].scope@)
                && chain@[0].not_before <= chain@[chain@.len() - 1].not_before
                && chain@[chain@.len() - 1].not_before <= now
                && now <= chain@[chain@.len() - 1].expiry
                && chain@[chain@.len() - 1].expiry <= chain@[0].expiry
                && (forall|i: int|
                    0 <= i < chain@.len()
                        ==> !spec_contains_hash(st.revoked_cids@, (#[trigger] chain@[i]).cid))
        ),
{
    if !chain_well_formed(chain, invoker) {
        Some(DenyReason::EmptyOrMalformedChain)
    } else if has_duplicate_cids(chain) {
        Some(DenyReason::CyclicChain)
    } else if (chain.len() as u64) > st.max_chain_depth {
        Some(DenyReason::ChainDepthExceeded)
    } else if !chain_sigs_valid(chain) {
        Some(DenyReason::InvalidSignature)
    } else if chain_has_revoked_cid(chain, st.revoked_cids.as_slice()) {
        Some(DenyReason::RevokedCid)
    } else if contains_u64(st.revoked_dids.as_slice(), invoker)
        || chain_has_did_in_set(chain, st.revoked_dids.as_slice())
    {
        Some(DenyReason::RevokedIssuer)
    } else if contains_u64(st.equivocators.as_slice(), invoker)
        || chain_has_did_in_set(chain, st.equivocators.as_slice())
    {
        Some(DenyReason::EquivocatingActor)
    } else if !chain_not_before_valid(chain, now) {
        Some(DenyReason::NotYetValid)
    } else if !chain_expiry_valid(chain, now) {
        Some(DenyReason::ExpiredDelegation)
    } else if !chain_scope_valid(chain, required_scope) {
        Some(DenyReason::ScopeEscalation)
    } else {
        proof {
            let last = (chain@.len() - 1) as int;
            lemma_chain_scope_attenuation_unbounded(chain@, 0, last);
            lemma_scope_sub_transitive(required_scope@, chain@[last].scope@, chain@[0].scope@);
            lemma_chain_time_monotonic_unbounded(chain@, 0, last);
        }
        None
    }
}

/// Boolean predicate wrapper mirroring `sim_core::kernel::valid_chain`.
///
/// Proves over unbounded delegation chains of arbitrary length `N`:
/// - `valid_chain(...) ==> leaf_scope ⊆ root_scope` AND `required_scope ⊆ root_scope`.
/// - Any revoked CID in `chain` forces `valid_chain(...) == false`.
pub fn valid_chain(
    st: &KernelState,
    chain: &[Delegation],
    invoker: u64,
    required_scope: &[ScopeEntry],
    now: u64,
) -> (ok: bool)
    ensures
        ok ==> (
            chain@.len() >= 1
                && spec_scope_sub(chain@[chain@.len() - 1].scope@, chain@[0].scope@)
                && spec_scope_sub(required_scope@, chain@[0].scope@)
                && (forall|i: int|
                    0 <= i < chain@.len()
                        ==> !spec_contains_hash(st.revoked_cids@, (#[trigger] chain@[i]).cid))
        ),
        (exists|i: int|
            0 <= i < chain@.len()
                && spec_contains_hash(st.revoked_cids@, (#[trigger] chain@[i]).cid))
            ==> !ok,
{
    validate_chain(st, chain, invoker, required_scope, now).is_none()
}

// ===========================================================================
// Part 2: High-Tier Authorization Guards (`admit_high_tier_guards`)
// ===========================================================================

/// Overflow-free checkpoint-epoch recovery window check mirroring
/// `sim_core::kernel::recovery_window_active`.
pub fn recovery_window_active(st: &KernelState) -> (active: bool)
    ensures
        active <==> spec_recovery_window_active(*st),
{
    if !st.recovery_pending {
        return false;
    }
    match st.current_checkpoint_epoch.checked_sub(st.recovery_start_epoch) {
        None => true,
        Some(elapsed) => elapsed < st.recovery_delay_epochs,
    }
}

/// Owner-root guard check mirroring `sim_core::kernel::validate_root_state` across all tiers.
pub fn validate_root_state(
    st: &KernelState,
    tier: Tier,
    manifest_epoch: u64,
    intent_root_epoch: u64,
) -> (reason: Option<DenyReason>)
    ensures
        (tier == Tier::High && st.root_equivocated) ==> reason.is_some(),
        (tier == Tier::High && spec_recovery_window_active(*st)) ==> reason.is_some(),
        reason.is_none() ==> (
            manifest_epoch == st.active_root_epoch
                && intent_root_epoch <= st.active_root_epoch
                && (tier == Tier::High ==> (
                    !st.root_equivocated
                        && !spec_recovery_window_active(*st)
                        && intent_root_epoch == st.active_root_epoch
                ))
        ),
{
    if manifest_epoch < st.active_root_epoch {
        Some(DenyReason::RootEpochRollback)
    } else if manifest_epoch > st.active_root_epoch {
        Some(DenyReason::StaleRootManifest)
    } else {
        match tier {
            Tier::High => {
                if st.root_equivocated {
                    Some(DenyReason::RootEquivocation)
                } else if recovery_window_active(st) {
                    Some(DenyReason::RecoveryPending)
                } else if intent_root_epoch != st.active_root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
            Tier::Low | Tier::Medium => {
                if intent_root_epoch > st.active_root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
        }
    }
}

/// High-tier owner-root guard check mirroring `sim_core::kernel::validate_root_state` (`Tier::High`).
pub fn validate_root_state_high(
    st: &KernelState,
    manifest_epoch: u64,
    intent_root_epoch: u64,
) -> (reason: Option<DenyReason>)
    ensures
        st.root_equivocated ==> reason.is_some(),
        spec_recovery_window_active(*st) ==> reason.is_some(),
        reason.is_none() ==> (
            !st.root_equivocated
                && !spec_recovery_window_active(*st)
                && manifest_epoch == st.active_root_epoch
                && intent_root_epoch == st.active_root_epoch
        ),
{
    validate_root_state(st, Tier::High, manifest_epoch, intent_root_epoch)
}

/// Executable pure all-tier admission guard kernel mirroring `sim_core::kernel::admit`
/// across `Tier::Low`, `Tier::Medium`, and `Tier::High`.
pub fn admit_guards(st: &KernelState, tier: Tier, req: &HighTierRequest) -> (decision: Decision)
    ensures
        // 1. Revocation fail-closed for arbitrary chain length N across all tiers:
        (exists|i: int|
            0 <= i < req.chain@.len()
                && spec_contains_hash(st.revoked_cids@, (#[trigger] req.chain@[i]).cid))
            ==> decision != Decision::Permit,
        // 2. Root equivocation freeze on High tier:
        (tier == Tier::High && st.root_equivocated) ==> decision != Decision::Permit,
        // 3. Recovery challenge window freeze on High tier:
        (tier == Tier::High && spec_recovery_window_active(*st)) ==> decision != Decision::Permit,
        // 4. Full Permit soundness across all tiers:
        decision == Decision::Permit ==> (
            req.chain@.len() >= 1
                && req.manifest_epoch == st.active_root_epoch
                && req.intent_root_epoch <= st.active_root_epoch
                && !req.policy_forbid_flag
                && spec_scope_sub(req.chain@[req.chain@.len() - 1].scope@, req.chain@[0].scope@)
                && spec_scope_sub(req.required_scope@, req.chain@[0].scope@)
                && (forall|i: int|
                    0 <= i < req.chain@.len()
                        ==> !spec_contains_hash(st.revoked_cids@, (#[trigger] req.chain@[i]).cid))
                && (tier != Tier::Low ==> req.causal_anchor_resolved)
                && (tier == Tier::High ==> (
                    !st.root_equivocated
                        && !spec_recovery_window_active(*st)
                        && req.intent_root_epoch == st.active_root_epoch
                        && st.quorum_k > 0
                        && req.qualified_witness_count >= st.quorum_k
                ))
        ),
{
    if let Some(reason) = validate_chain(
        st,
        req.chain.as_slice(),
        req.invoker,
        req.required_scope.as_slice(),
        req.now,
    ) {
        return Decision::Deny(reason);
    }
    match tier {
        Tier::Low => {
            if let Some(reason) =
                validate_root_state(st, Tier::Low, req.manifest_epoch, req.intent_root_epoch)
            {
                Decision::Deny(reason)
            } else if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
        Tier::Medium => {
            if !req.causal_anchor_resolved {
                Decision::Deny(DenyReason::MissingCausalAnchor)
            } else if let Some(reason) =
                validate_root_state(st, Tier::Medium, req.manifest_epoch, req.intent_root_epoch)
            {
                Decision::Deny(reason)
            } else if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
        Tier::High => {
            if !req.causal_anchor_resolved {
                return Decision::Deny(DenyReason::MissingCausalAnchor);
            }
            if st.quorum_k == 0 {
                return Decision::Deny(DenyReason::InsufficientWitnessQuorum);
            }
            if let Some(reason) = req.witness_guard_error {
                return Decision::Deny(reason);
            }
            if req.qualified_witness_count < st.quorum_k {
                return Decision::Deny(DenyReason::InsufficientWitnessQuorum);
            }
            if let Some(reason) = req.presence_guard_error {
                return Decision::Deny(reason);
            }
            if let Some(reason) =
                validate_root_state(st, Tier::High, req.manifest_epoch, req.intent_root_epoch)
            {
                return Decision::Deny(reason);
            }
            if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
    }
}

/// Executable pure high-tier admission guard kernel mirroring `sim_core::kernel::admit` (`Tier::High`).
///
/// Proves over unbounded delegation chains and revocation sets:
/// - Revocation fail-closed (`revoked_cids.contains(d.cid) ==> Decision::Deny(_)`).
/// - Root equivocation freeze (`st.root_equivocated ==> Decision::Deny(_)`).
/// - Recovery window freeze (`spec_recovery_window_active(st) ==> Decision::Deny(_)`).
/// - Permit soundness: `Decision::Permit` implies monotonic scope attenuation `leaf_scope ⊆ root_scope`,
///   `required_scope ⊆ root_scope`, non-revoked chain, and non-equivocated matching root epoch.
pub fn admit_high_tier_guards(st: &KernelState, req: &HighTierRequest) -> (decision: Decision)
    ensures
        // 1. Revocation fail-closed for arbitrary chain length N:
        (exists|i: int|
            0 <= i < req.chain@.len()
                && spec_contains_hash(st.revoked_cids@, (#[trigger] req.chain@[i]).cid))
            ==> decision != Decision::Permit,
        // 2. Root equivocation freeze:
        st.root_equivocated ==> decision != Decision::Permit,
        // 3. Recovery challenge window freeze:
        spec_recovery_window_active(*st) ==> decision != Decision::Permit,
        // 4. Full Permit soundness:
        decision == Decision::Permit ==> (
            req.chain@.len() >= 1
                && !st.root_equivocated
                && !spec_recovery_window_active(*st)
                && req.manifest_epoch == st.active_root_epoch
                && req.intent_root_epoch == st.active_root_epoch
                && req.causal_anchor_resolved
                && st.quorum_k > 0
                && req.qualified_witness_count >= st.quorum_k
                && !req.policy_forbid_flag
                && spec_scope_sub(req.chain@[req.chain@.len() - 1].scope@, req.chain@[0].scope@)
                && spec_scope_sub(req.required_scope@, req.chain@[0].scope@)
                && (forall|i: int|
                    0 <= i < req.chain@.len()
                        ==> !spec_contains_hash(st.revoked_cids@, (#[trigger] req.chain@[i]).cid))
        ),
{
    admit_guards(st, Tier::High, req)
}

// ===========================================================================
// Part 3: Unbounded Root Transition Verification (`valid_root_transition`)
// ===========================================================================

fn root_manifest_sig_valid(m: &RootManifest) -> (ok: bool)
    ensures
        ok <==> (m.sig_signer == m.root_did && m.sig_verified),
{
    m.sig_signer == m.root_did && m.sig_verified
}

fn guardian_enrolled(guardians: &[GuardianEntry], did: u64) -> (enrolled: bool)
    ensures
        enrolled <==> exists|i: int|
            0 <= i < guardians@.len() && (#[trigger] guardians@[i]).did == did,
{
    let mut i: usize = 0;
    while i < guardians.len()
        invariant
            0 <= i <= guardians@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] guardians@[k]).did != did,
        decreases guardians@.len() - i,
    {
        if guardians[i].did == did {
            assert(guardians@[i as int].did == did);
            return true;
        }
        i = i + 1;
    }
    false
}

fn is_qualified_guardian_approval(
    prev: &RootManifest,
    new_m: &RootManifest,
    a: &GuardianApproval,
) -> (ok: bool)
{
    a.sig_signer == a.guardian
        && a.sig_verified
        && a.target_epoch == new_m.epoch
        && a.target_manifest_hash.eq_hash(new_m.manifest_hash)
        && guardian_enrolled(prev.guardians.as_slice(), a.guardian)
}

fn qualified_recovery_guardian_dids(
    prev: &RootManifest,
    new_m: &RootManifest,
    approvals: &[GuardianApproval],
) -> (dids: Vec<u64>)
{
    let mut out: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < approvals.len()
        invariant
            0 <= i <= approvals@.len(),
        decreases approvals@.len() - i,
    {
        let a = &approvals[i];
        if is_qualified_guardian_approval(prev, new_m, a) && !contains_u64(out.as_slice(), a.guardian)
        {
            out.push(a.guardian);
        }
        i = i + 1;
    }
    out
}

fn has_guardian_of_class(
    guardians: &[GuardianEntry],
    verified_dids: &[u64],
    gclass: GuardianClass,
) -> (found: bool)
    ensures
        found <==> exists|i: int, j: int|
            0 <= i < verified_dids@.len()
                && 0 <= j < guardians@.len()
                && (#[trigger] guardians@[j]).did == (#[trigger] verified_dids@[i])
                && guardians@[j].gclass == gclass,
{
    let mut i: usize = 0;
    while i < verified_dids.len()
        invariant
            0 <= i <= verified_dids@.len(),
            forall|a: int, b: int|
                0 <= a < i && 0 <= b < guardians@.len()
                    ==> !((#[trigger] guardians@[b]).did == (#[trigger] verified_dids@[a])
                        && guardians@[b].gclass == gclass),
        decreases verified_dids@.len() - i,
    {
        let d = verified_dids[i];
        let mut j: usize = 0;
        while j < guardians.len()
            invariant
                0 <= i < verified_dids@.len(),
                d == verified_dids@[i as int],
                0 <= j <= guardians@.len(),
                forall|b: int|
                    0 <= b < j ==> !((#[trigger] guardians@[b]).did == d
                        && guardians@[b].gclass == gclass),
            decreases guardians@.len() - j,
        {
            if guardians[j].did == d && eq_gclass(guardians[j].gclass, gclass) {
                assert(guardians@[j as int].did == verified_dids@[i as int]
                    && guardians@[j as int].gclass == gclass);
                return true;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    false
}

fn has_mixed_guardian_classes(guardians: &[GuardianEntry], verified_dids: &[u64]) -> (mixed: bool)
{
    has_guardian_of_class(guardians, verified_dids, GuardianClass::Human)
        && has_guardian_of_class(guardians, verified_dids, GuardianClass::Device)
}

/// Executable pure root transition validator mirroring `sim_core::kernel::valid_root_transition`
/// over unbounded guardian lists and guardian approvals.
///
/// Proves that EVERY accepted root transition satisfies:
/// 1. Non-zero successor commitment on both `prev` and `new_manifest`.
/// 2. Strictly increasing root epoch (`new_manifest.epoch == prev.epoch + 1` and
///    `new_manifest.epoch > prev.epoch`, with zero `u64` overflow).
/// 3. Cryptographic predecessor hash chaining (`new_manifest.prev_manifest_hash == Some(prev.manifest_hash)`).
/// 4. Valid signature on `new_manifest`, and for `GuardianRecovery`: non-vetoed, elapsed challenge
///    window, and respected veto cooldown.
pub fn valid_root_transition(
    prev: &RootManifest,
    last_veto_epoch: Option<u64>,
    tr: &RootTransition,
) -> (ok: bool)
    ensures
        ok ==> (
            prev.successor_commitment != Hash256::spec_zero()
                && spec_target_manifest(*tr).successor_commitment != Hash256::spec_zero()
                && prev.epoch < u64::MAX
                && spec_target_manifest(*tr).epoch == prev.epoch + 1
                && spec_target_manifest(*tr).epoch > prev.epoch
                && spec_target_manifest(*tr).prev_manifest_hash == Some(prev.manifest_hash)
                && spec_target_manifest(*tr).sig_signer == spec_target_manifest(*tr).root_did
                && spec_target_manifest(*tr).sig_verified
        ),
        match tr {
            RootTransition::GuardianRecovery {
                initiated_at_epoch,
                completed_at_epoch,
                vetoed,
                ..
            } => {
                ok ==> (
                    !*vetoed
                        && *completed_at_epoch >= *initiated_at_epoch
                        && (*completed_at_epoch - *initiated_at_epoch) >= prev.recovery_delay_epochs
                        && prev.guardian_threshold >= 1
                        && match last_veto_epoch {
                            None => true,
                            Some(v) => {
                                *initiated_at_epoch >= v
                                    && (*initiated_at_epoch - v) >= prev.veto_cooldown_epochs
                            }
                        }
                )
            }
            RootTransition::SuccessorReveal {
                revealed_key,
                revealed_key_commitment,
                new_manifest,
                ..
            } => {
                ok ==> (
                    *revealed_key == new_manifest.root_did
                        && *revealed_key_commitment == prev.successor_commitment
                )
            }
        },
{
    match tr {
        RootTransition::SuccessorReveal {
            prev_epoch,
            new_manifest,
            revealed_key,
            revealed_key_commitment,
            prev_root_sig_signer,
            prev_root_sig_verified,
        } => {
            let next_epoch_ok = match prev.epoch.checked_add(1) {
                Some(e) => e == new_manifest.epoch,
                None => false,
            };
            *prev_epoch == prev.epoch
                && !prev.successor_commitment.is_zero()
                && !new_manifest.successor_commitment.is_zero()
                && next_epoch_ok
                && eq_opt_hash(new_manifest.prev_manifest_hash, Some(prev.manifest_hash))
                && *revealed_key == new_manifest.root_did
                && revealed_key_commitment.eq_hash(prev.successor_commitment)
                && *prev_root_sig_signer == prev.root_did
                && *prev_root_sig_verified
                && root_manifest_sig_valid(new_manifest)
        }
        RootTransition::GuardianRecovery {
            prev_epoch,
            new_manifest,
            approvals,
            initiated_at_epoch,
            completed_at_epoch,
            vetoed,
        } => {
            let verified =
                qualified_recovery_guardian_dids(prev, new_manifest, approvals.as_slice());
            let cooldown_ok = match last_veto_epoch {
                None => true,
                Some(v) => match initiated_at_epoch.checked_sub(v) {
                    Some(elapsed) => elapsed >= prev.veto_cooldown_epochs,
                    None => false,
                },
            };
            let challenge_elapsed = match completed_at_epoch.checked_sub(*initiated_at_epoch) {
                Some(elapsed) => elapsed >= prev.recovery_delay_epochs,
                None => false,
            };
            let next_epoch_ok = match prev.epoch.checked_add(1) {
                Some(e) => e == new_manifest.epoch,
                None => false,
            };
            *prev_epoch == prev.epoch
                && !prev.successor_commitment.is_zero()
                && !new_manifest.successor_commitment.is_zero()
                && next_epoch_ok
                && eq_opt_hash(new_manifest.prev_manifest_hash, Some(prev.manifest_hash))
                && !*vetoed
                && cooldown_ok
                && challenge_elapsed
                && prev.guardian_threshold >= 1
                && (verified.len() as u64) >= prev.guardian_threshold
                && has_mixed_guardian_classes(prev.guardians.as_slice(), verified.as_slice())
                && root_manifest_sig_valid(new_manifest)
        }
    }
}

} // verus!
