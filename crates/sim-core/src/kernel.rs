//! Frozen Phase 0 `PolicyKernel` & `StateMachine` Rust mirror signatures.
//!
//! Mirrors `lean/DaemonSpec/Capability.lean`, `CoPresenceDAG.lean`,
//! `PolicyKernel.lean`, and `StateMachine.lean` with identical `DenyReason` precedence.

use crate::dolev_yao::{
    VerifyOracle, delegation_payload_hash, epoch_payload_hash, presence_payload_hash, verify_sig,
    witness_payload_hash,
};
use crate::types::{
    Decision, Delegation, DenyReason, Did, EpochHeader, FaultEvidence, Hash, IntentRequest,
    NodeState, PolicyReceipt, ScopeEntry, Tier, Timestamp, UserPresenceAttestation, WitnessReceipt,
    scope_sub,
};

fn chain_links_well_formed(chain: &[Delegation]) -> bool {
    if chain.is_empty() {
        return false;
    }
    chain
        .windows(2)
        .all(|w| w[1].parent_cid == Some(w[0].cid) && w[1].issuer == w[0].audience)
}

fn chain_well_formed(chain: &[Delegation], invoker: Did) -> bool {
    let Some(root) = chain.first() else {
        return false;
    };
    let Some(leaf) = chain.last() else {
        return false;
    };
    root.parent_cid.is_none() && chain_links_well_formed(chain) && leaf.audience == invoker
}

fn has_duplicate_cids(chain: &[Delegation]) -> bool {
    for (i, d) in chain.iter().enumerate() {
        if chain[i + 1..].iter().any(|r| r.cid == d.cid) {
            return true;
        }
    }
    false
}

fn chain_sigs_valid<O: VerifyOracle + ?Sized>(oracle: &O, chain: &[Delegation]) -> bool {
    chain
        .iter()
        .all(|d| d.sig.signer == d.issuer && verify_sig(oracle, &d.sig, delegation_payload_hash(d)))
}

fn chain_not_before_valid(chain: &[Delegation], now: Timestamp) -> bool {
    chain.iter().all(|d| d.not_before <= now)
        && chain.windows(2).all(|w| w[0].not_before <= w[1].not_before)
}

fn chain_expiry_valid(chain: &[Delegation], now: Timestamp) -> bool {
    chain.iter().all(|d| now <= d.expiry) && chain.windows(2).all(|w| w[1].expiry <= w[0].expiry)
}

fn chain_scope_valid(chain: &[Delegation], required_scope: &[ScopeEntry]) -> bool {
    let Some(leaf) = chain.last() else {
        return false;
    };
    chain
        .windows(2)
        .all(|w| scope_sub(&w[1].scope, &w[0].scope))
        && scope_sub(required_scope, &leaf.scope)
}

/// Structural, acyclic, cryptographic signature, adjacent-link monotonicity, and scope
/// attenuation check for a delegation chain (excluding numeric depth, validity-window bounds,
/// revocations, and equivocation checks, which Cedar enforces directly over raw evidence).
#[must_use]
pub fn chain_structural_sigs_and_scope_valid<O: VerifyOracle + ?Sized>(
    oracle: &O,
    chain: &[Delegation],
    invoker: Did,
    required_scope: &[ScopeEntry],
) -> bool {
    chain_well_formed(chain, invoker)
        && !has_duplicate_cids(chain)
        && chain_sigs_valid(oracle, chain)
        && chain.windows(2).all(|w| w[0].not_before <= w[1].not_before)
        && chain.windows(2).all(|w| w[1].expiry <= w[0].expiry)
        && chain_scope_valid(chain, required_scope)
}

/// Validates a root-to-leaf delegation chain following canonical precedence rules 1–10.
#[must_use]
pub fn validate_chain<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    chain: &[Delegation],
    invoker: Did,
    required_scope: &[ScopeEntry],
    now: Timestamp,
) -> Option<DenyReason> {
    if !chain_well_formed(chain, invoker) {
        Some(DenyReason::EmptyOrMalformedChain)
    } else if has_duplicate_cids(chain) {
        Some(DenyReason::CyclicChain)
    } else if (chain.len() as u64) > st.max_chain_depth {
        Some(DenyReason::ChainDepthExceeded)
    } else if !chain_sigs_valid(oracle, chain) {
        Some(DenyReason::InvalidSignature)
    } else if chain.iter().any(|d| st.revoked_cids.contains(&d.cid)) {
        Some(DenyReason::RevokedCid)
    } else if st.revoked_dids.contains(&invoker)
        || chain.iter().any(|d| st.revoked_dids.contains(&d.issuer))
    {
        Some(DenyReason::RevokedIssuer)
    } else if st.equivocators.contains(&invoker)
        || chain.iter().any(|d| st.equivocators.contains(&d.issuer))
    {
        Some(DenyReason::EquivocatingActor)
    } else if !chain_not_before_valid(chain, now) {
        Some(DenyReason::NotYetValid)
    } else if !chain_expiry_valid(chain, now) {
        Some(DenyReason::ExpiredDelegation)
    } else if !chain_scope_valid(chain, required_scope) {
        Some(DenyReason::ScopeEscalation)
    } else {
        None
    }
}

/// Boolean predicate wrapper mirroring `DaemonSpec.validChain`.
#[must_use]
pub fn valid_chain<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    chain: &[Delegation],
    invoker: Did,
    required_scope: &[ScopeEntry],
    now: Timestamp,
) -> bool {
    validate_chain(oracle, st, chain, invoker, required_scope, now).is_none()
}

#[must_use]
pub fn witness_sig_valid<O: VerifyOracle + ?Sized>(oracle: &O, w: &WitnessReceipt) -> bool {
    w.sig.signer == w.witness && verify_sig(oracle, &w.sig, witness_payload_hash(w))
}

#[must_use]
pub const fn witness_fresh(st: &NodeState, now: Timestamp, w: &WitnessReceipt) -> bool {
    w.timestamp <= now && (now - w.timestamp) <= st.max_witness_age_sec
}

#[must_use]
pub const fn witness_in_range(st: &NodeState, w: &WitnessReceipt) -> bool {
    w.distance_cm <= st.radius_cm
}

#[must_use]
pub fn is_qualified_witness<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    subject: Did,
    expected_epoch_hash: Hash,
    now: Timestamp,
    w: &WitnessReceipt,
) -> bool {
    witness_sig_valid(oracle, w)
        && st.trusted_witnesses.contains(&w.witness)
        && !st.revoked_dids.contains(&w.witness)
        && !st.equivocators.contains(&w.witness)
        && w.witness != subject
        && w.subject == subject
        && w.epoch_hash == expected_epoch_hash
        && witness_in_range(st, w)
        && witness_fresh(st, now, w)
}

#[must_use]
pub fn qualified_witness_dids<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    subject: Did,
    expected_epoch_hash: Hash,
    now: Timestamp,
    witnesses: &[WitnessReceipt],
) -> Vec<Did> {
    let mut out = Vec::new();
    for w in witnesses {
        if is_qualified_witness(oracle, st, subject, expected_epoch_hash, now, w)
            && !out.contains(&w.witness)
        {
            out.push(w.witness);
        }
    }
    out
}

#[must_use]
pub fn has_known_epoch(st: &NodeState, anchor: Hash) -> bool {
    st.known_epochs.iter().any(|e| e.root_hash == anchor)
}

#[must_use]
pub fn causal_anchor_resolved(st: &NodeState, req: &IntentRequest) -> bool {
    req.causal_anchor.is_some_and(|h| has_known_epoch(st, h))
}

#[must_use]
pub fn epoch_sig_valid<O: VerifyOracle + ?Sized>(oracle: &O, e: &EpochHeader) -> bool {
    e.sig.signer == e.author && verify_sig(oracle, &e.sig, epoch_payload_hash(e))
}

#[must_use]
pub fn valid_epoch_checkpoint<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    e: &EpochHeader,
) -> bool {
    if !(epoch_sig_valid(oracle, e)
        && !st.revoked_dids.contains(&e.author)
        && !st.equivocators.contains(&e.author))
    {
        return false;
    }
    if e.seq == 0 {
        return true;
    }
    !e.parents.is_empty()
        && e.parents.iter().all(|&p| has_known_epoch(st, p))
        && !qualified_witness_dids(
            oracle,
            st,
            e.author,
            e.root_hash,
            e.timestamp,
            &e.witness_countersigs,
        )
        .is_empty()
}

#[must_use]
pub fn detect_equivocation<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    e: &EpochHeader,
) -> Option<FaultEvidence> {
    if !epoch_sig_valid(oracle, e) {
        return None;
    }
    st.known_epochs
        .iter()
        .find(|existing| {
            existing.author == e.author
                && existing.seq == e.seq
                && existing.root_hash != e.root_hash
        })
        .map(|existing| FaultEvidence {
            actor: e.author,
            seq: e.seq,
            root_hash1: existing.root_hash,
            root_hash2: e.root_hash,
        })
}

/// Validate witness bundle for `Tier::High` requests following canonical precedence 12a–12g.
#[must_use]
pub fn validate_witnesses<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
    anchor_hash: Hash,
) -> Option<DenyReason> {
    if st.quorum_k == 0 {
        Some(DenyReason::InsufficientWitnessQuorum)
    } else if req.witnesses.iter().any(|w| !witness_sig_valid(oracle, w)) {
        Some(DenyReason::InvalidSignature)
    } else if req
        .witnesses
        .iter()
        .any(|w| st.revoked_dids.contains(&w.witness))
    {
        Some(DenyReason::RevokedWitness)
    } else if req
        .witnesses
        .iter()
        .any(|w| st.equivocators.contains(&w.witness))
    {
        Some(DenyReason::EquivocatingActor)
    } else if req.witnesses.iter().any(|w| !witness_in_range(st, w)) {
        Some(DenyReason::WitnessOutOfRange)
    } else if req.witnesses.iter().any(|w| !witness_fresh(st, req.now, w)) {
        Some(DenyReason::WitnessStale)
    } else {
        let qualified = qualified_witness_dids(
            oracle,
            st,
            req.invoker,
            anchor_hash,
            req.now,
            &req.witnesses,
        );
        if (qualified.len() as u64) < st.quorum_k {
            Some(DenyReason::InsufficientWitnessQuorum)
        } else {
            None
        }
    }
}

/// Verify the cryptographic signature on a `UserPresenceAttestation`.
#[must_use]
pub fn presence_sig_valid<O: VerifyOracle + ?Sized>(
    oracle: &O,
    a: &UserPresenceAttestation,
) -> bool {
    a.sig.signer == a.authenticator && verify_sig(oracle, &a.sig, presence_payload_hash(a))
}

/// Returns `true` iff `a.authenticator` is enrolled and neither revoked nor equivocating.
#[must_use]
pub fn presence_key_enrolled(st: &NodeState, a: &UserPresenceAttestation) -> bool {
    st.trusted_authenticators.contains(&a.authenticator)
        && !st.revoked_dids.contains(&a.authenticator)
        && !st.equivocators.contains(&a.authenticator)
}

/// Returns `true` iff `a.attested_at <= st.local_clock` and
/// `st.local_clock - a.attested_at <= st.max_presence_age_sec`.
#[must_use]
pub const fn presence_fresh(st: &NodeState, a: &UserPresenceAttestation) -> bool {
    a.attested_at <= st.local_clock && (st.local_clock - a.attested_at) <= st.max_presence_age_sec
}

/// Validate user-presence attestation for `Tier::High` requests following canonical precedence 13a–13c.
#[must_use]
pub fn validate_presence<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
) -> Option<DenyReason> {
    let Some(a) = req.presence.as_ref() else {
        return Some(DenyReason::MissingUserPresence);
    };
    if !presence_sig_valid(oracle, a)
        || !presence_key_enrolled(st, a)
        || a.subject != req.invoker
        || a.challenge_hash != req.intent_challenge_hash
        || !a.user_verified
    {
        Some(DenyReason::InvalidUserPresence)
    } else if !presence_fresh(st, a) {
        Some(DenyReason::StaleUserPresence)
    } else {
        None
    }
}

/// Pure total authorization kernel mirroring `DaemonSpec.PolicyKernel.admit` 1:1.
#[must_use]
pub fn admit<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
) -> Decision {
    if let Some(reason) = validate_chain(
        oracle,
        st,
        &req.chain,
        req.invoker,
        &req.required_scope,
        req.now,
    ) {
        return Decision::Deny(reason);
    }

    match req.tier {
        Tier::Low => {
            if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
        Tier::Medium => {
            if !causal_anchor_resolved(st, req) {
                Decision::Deny(DenyReason::MissingCausalAnchor)
            } else if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
        Tier::High => {
            let Some(anchor_hash) = req.causal_anchor else {
                return Decision::Deny(DenyReason::MissingCausalAnchor);
            };
            if !has_known_epoch(st, anchor_hash) {
                return Decision::Deny(DenyReason::MissingCausalAnchor);
            }
            if let Some(reason) = validate_witnesses(oracle, st, req, anchor_hash) {
                return Decision::Deny(reason);
            }
            if let Some(reason) = validate_presence(oracle, st, req) {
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

/// Evaluate `req` and emit a structured `PolicyReceipt`.
#[must_use]
pub fn evaluate_intent<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
) -> PolicyReceipt {
    let decision = admit(oracle, st, req);
    let anchored = causal_anchor_resolved(st, req);
    let witness_count = req.causal_anchor.map_or(0, |h| {
        qualified_witness_dids(oracle, st, req.invoker, h, req.now, &req.witnesses).len() as u64
    });
    PolicyReceipt {
        request_id: req.request_id,
        decision: decision.kind(),
        deny_reason: decision.deny_reason(),
        evaluated_at: req.now,
        verified_witness_count: witness_count,
        chain_depth: req.chain.len() as u64,
        causal_anchored: anchored,
    }
}

fn union_unique<T: Copy + Eq>(a: &[T], b: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    for &x in a.iter().chain(b.iter()) {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

/// CRDT join-semilattice state merge mirroring `DaemonSpec.StateMachine.mergeState`.
#[must_use]
pub fn merge_state(a: &NodeState, b: &NodeState) -> NodeState {
    NodeState {
        local_clock: a.local_clock.max(b.local_clock),
        revoked_cids: union_unique(&a.revoked_cids, &b.revoked_cids),
        revoked_dids: union_unique(&a.revoked_dids, &b.revoked_dids),
        trusted_witnesses: a.trusted_witnesses.clone(),
        trusted_authenticators: a.trusted_authenticators.clone(),
        known_epochs: a.known_epochs.clone(),
        equivocators: union_unique(&a.equivocators, &b.equivocators),
        quorum_k: a.quorum_k,
        max_chain_depth: a.max_chain_depth,
        radius_cm: a.radius_cm,
        max_witness_age_sec: a.max_witness_age_sec,
        max_presence_age_sec: a.max_presence_age_sec,
    }
}

/// Set-equivalence predicate on slices mirroring `DaemonSpec.ListSetEq`.
#[must_use]
pub fn list_set_eq<T: Eq>(xs: &[T], ys: &[T]) -> bool {
    xs.iter().all(|x| ys.contains(x)) && ys.iter().all(|y| xs.contains(y))
}

/// Security-set equivalence mirroring `DaemonSpec.SecuritySetsEq` over
/// `(revoked_cids, revoked_dids, equivocators)`.
#[must_use]
pub fn security_sets_eq(a: &NodeState, b: &NodeState) -> bool {
    list_set_eq(&a.revoked_cids, &b.revoked_cids)
        && list_set_eq(&a.revoked_dids, &b.revoked_dids)
        && list_set_eq(&a.equivocators, &b.equivocators)
}

/// Monotonic revocation merge mirroring `Step.mergeRevocations`.
#[must_use]
pub fn merge_revocations(st: &NodeState, cids: &[Hash], dids: &[Did]) -> NodeState {
    let mut next = st.clone();
    next.revoked_cids = union_unique(&st.revoked_cids, cids);
    next.revoked_dids = union_unique(&st.revoked_dids, dids);
    next
}

/// Monotonic equivocator merge mirroring `Step.mergeEquivocators`.
#[must_use]
pub fn merge_equivocators(st: &NodeState, eqs: &[Did]) -> NodeState {
    let mut next = st.clone();
    next.equivocators = union_unique(&st.equivocators, eqs);
    next
}

/// Monotonic virtual clock advance mirroring `Step.advanceClock`.
#[must_use]
pub fn advance_clock(st: &NodeState, delta: Timestamp) -> NodeState {
    let mut next = st.clone();
    next.local_clock = st.local_clock.saturating_add(delta);
    next
}

/// Deterministic epoch ingestion mirroring `DaemonSpec.StateMachine.ingestEpochFn`.
#[must_use]
pub fn ingest_epoch<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    e: &EpochHeader,
) -> (NodeState, Option<FaultEvidence>) {
    if let Some(ev) = detect_equivocation(oracle, st, e) {
        let mut next = st.clone();
        if !next.equivocators.contains(&e.author) {
            next.equivocators.push(e.author);
        }
        return (next, Some(ev));
    }
    if valid_epoch_checkpoint(oracle, st, e) {
        let mut next = st.clone();
        next.known_epochs.insert(0, e.clone());
        return (next, None);
    }
    (st.clone(), None)
}
