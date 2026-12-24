//! Frozen Phase 0 `PolicyKernel` & `StateMachine` Rust mirror signatures.
//!
//! Mirrors `lean/DaemonSpec/Capability.lean`, `CoPresenceDAG.lean`,
//! `PolicyKernel.lean`, and `StateMachine.lean` with identical `DenyReason` precedence.

use crate::dolev_yao::{
    VerifyOracle, delegation_payload_hash, epoch_payload_hash, guardian_approval_payload_hash,
    presence_payload_hash, recovery_veto_payload_hash, root_manifest_payload_hash,
    root_transition_payload_hash, verify_sig, witness_payload_hash,
};
use crate::types::{
    Decision, Delegation, DenyReason, Did, EpochHeader, FaultEvidence, GuardianApproval,
    GuardianClass, GuardianEntry, Hash, IntentRequest, NodeState, PolicyReceipt, RecoveryVeto,
    RootFaultEvidence, RootManifest, RootTransition, ScopeEntry, Tier, Timestamp,
    UserPresenceAttestation, WitnessReceipt, scope_sub,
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

/// Returns `true` iff a guardian recovery challenge window is currently active and unelapsed
/// in checkpoint epochs (`st.current_checkpoint_epoch < st.recovery_start_epoch + st.recovery_delay_epochs`),
/// using overflow-free subtraction matching Lean's mathematical `Nat` arithmetic.
#[must_use]
pub const fn recovery_window_active(st: &NodeState) -> bool {
    if !st.recovery_pending {
        return false;
    }
    match st
        .current_checkpoint_epoch
        .checked_sub(st.recovery_start_epoch)
    {
        None => true,
        Some(elapsed) => elapsed < st.recovery_delay_epochs,
    }
}

/// Validate owner-root epoch consistency, equivocation lock, recovery challenge window,
/// and tier-specific carry-forward grandfathering (canonical precedence 14a–14e).
#[must_use]
pub const fn validate_root_state(st: &NodeState, req: &IntentRequest) -> Option<DenyReason> {
    if req.manifest_epoch < st.active_root_epoch {
        Some(DenyReason::RootEpochRollback)
    } else if req.manifest_epoch > st.active_root_epoch {
        Some(DenyReason::StaleRootManifest)
    } else {
        match req.tier {
            Tier::High => {
                if st.root_equivocated {
                    Some(DenyReason::RootEquivocation)
                } else if recovery_window_active(st) {
                    Some(DenyReason::RecoveryPending)
                } else if req.intent_root_epoch != st.active_root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
            Tier::Low | Tier::Medium => {
                if req.intent_root_epoch > st.active_root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
        }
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
            if let Some(reason) = validate_root_state(st, req) {
                Decision::Deny(reason)
            } else if req.policy_forbid_flag {
                Decision::Deny(DenyReason::PolicyForbid)
            } else {
                Decision::Permit
            }
        }
        Tier::Medium => {
            if !causal_anchor_resolved(st, req) {
                Decision::Deny(DenyReason::MissingCausalAnchor)
            } else if let Some(reason) = validate_root_state(st, req) {
                Decision::Deny(reason)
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
            if let Some(reason) = validate_root_state(st, req) {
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
        active_root_epoch: a.active_root_epoch,
        active_manifest_hash: a.active_manifest_hash,
        active_successor_commitment: a.active_successor_commitment,
        root_equivocated: a.root_equivocated || b.root_equivocated,
        recovery_pending: a.recovery_pending,
        recovery_start_epoch: a.recovery_start_epoch,
        recovery_delay_epochs: a.recovery_delay_epochs,
        current_checkpoint_epoch: a.current_checkpoint_epoch.max(b.current_checkpoint_epoch),
        last_veto_epoch: a.last_veto_epoch,
        veto_cooldown_epochs: a.veto_cooldown_epochs,
        known_root_manifests: a.known_root_manifests.clone(),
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

/// Verify the cryptographic signature on a `RootManifest`.
#[must_use]
pub fn root_manifest_sig_valid<O: VerifyOracle + ?Sized>(oracle: &O, m: &RootManifest) -> bool {
    m.sig.signer == m.root_did && verify_sig(oracle, &m.sig, root_manifest_payload_hash(m))
}

/// Verify the cryptographic signature on a `GuardianApproval`.
#[must_use]
pub fn guardian_approval_sig_valid<O: VerifyOracle + ?Sized>(
    oracle: &O,
    a: &GuardianApproval,
) -> bool {
    a.sig.signer == a.guardian && verify_sig(oracle, &a.sig, guardian_approval_payload_hash(a))
}

/// Verify the cryptographic signature on a `RecoveryVeto`.
#[must_use]
pub fn recovery_veto_sig_valid<O: VerifyOracle + ?Sized>(oracle: &O, v: &RecoveryVeto) -> bool {
    v.sig.signer == v.root_did && verify_sig(oracle, &v.sig, recovery_veto_payload_hash(v))
}

/// Mirrors `DaemonSpec.validGenesisManifest`: epoch 0, no predecessor, mandatory non-zero
/// `successor_commitment`, and valid self-signature.
#[must_use]
pub fn valid_genesis_manifest<O: VerifyOracle + ?Sized>(oracle: &O, m: &RootManifest) -> bool {
    m.epoch == 0
        && m.prev_manifest_hash.is_none()
        && m.successor_commitment != Hash::ZERO
        && root_manifest_sig_valid(oracle, m)
}

/// Returns `true` iff `a` is a validly signed approval from an enrolled guardian in
/// `prev.guardians` targeting `(new_m.epoch, new_m.manifest_hash)`.
#[must_use]
pub fn is_qualified_guardian_approval<O: VerifyOracle + ?Sized>(
    oracle: &O,
    prev: &RootManifest,
    new_m: &RootManifest,
    a: &GuardianApproval,
) -> bool {
    guardian_approval_sig_valid(oracle, a)
        && a.target_epoch == new_m.epoch
        && a.target_manifest_hash == new_m.manifest_hash
        && prev.guardians.iter().any(|g| g.did == a.guardian)
}

/// Deduplicated list of verified guardian DIDs approving `new_m`.
#[must_use]
pub fn qualified_recovery_guardian_dids<O: VerifyOracle + ?Sized>(
    oracle: &O,
    prev: &RootManifest,
    new_m: &RootManifest,
    approvals: &[GuardianApproval],
) -> Vec<Did> {
    let mut out = Vec::new();
    for a in approvals {
        if is_qualified_guardian_approval(oracle, prev, new_m, a) && !out.contains(&a.guardian) {
            out.push(a.guardian);
        }
    }
    out
}

/// Returns `true` iff `verified_dids` contains at least one enrolled `Human` guardian
/// AND at least one enrolled `Device` guardian in `guardians`.
#[must_use]
pub fn has_mixed_guardian_classes(guardians: &[GuardianEntry], verified_dids: &[Did]) -> bool {
    let has_human = verified_dids.iter().any(|&d| {
        guardians
            .iter()
            .any(|g| g.did == d && g.gclass == GuardianClass::Human)
    });
    let has_device = verified_dids.iter().any(|&d| {
        guardians
            .iter()
            .any(|g| g.did == d && g.gclass == GuardianClass::Device)
    });
    has_human && has_device
}

/// Mirrors `DaemonSpec.validRootTransition` 1:1 with overflow-free checkpoint arithmetic.
#[must_use]
pub fn valid_root_transition<O: VerifyOracle + ?Sized, F: Fn(Did) -> Hash>(
    oracle: &O,
    commit_fn: F,
    prev: &RootManifest,
    last_veto_epoch: Option<u64>,
    tr: &RootTransition,
) -> bool {
    match tr {
        RootTransition::SuccessorReveal {
            prev_epoch,
            new_manifest,
            revealed_key,
            prev_root_sig,
        } => {
            *prev_epoch == prev.epoch
                && prev.successor_commitment != Hash::ZERO
                && new_manifest.successor_commitment != Hash::ZERO
                && prev.epoch.checked_add(1) == Some(new_manifest.epoch)
                && new_manifest.prev_manifest_hash == Some(prev.manifest_hash)
                && *revealed_key == new_manifest.root_did
                && commit_fn(*revealed_key) == prev.successor_commitment
                && prev_root_sig.signer == prev.root_did
                && verify_sig(
                    oracle,
                    prev_root_sig,
                    root_transition_payload_hash(
                        prev.epoch,
                        new_manifest.epoch,
                        new_manifest.root_did,
                        new_manifest.manifest_hash,
                    ),
                )
                && root_manifest_sig_valid(oracle, new_manifest)
        }
        RootTransition::GuardianRecovery {
            prev_epoch,
            new_manifest,
            approvals,
            initiated_at_epoch,
            completed_at_epoch,
            vetoed,
        } => {
            let verified = qualified_recovery_guardian_dids(oracle, prev, new_manifest, approvals);
            let cooldown_ok = match last_veto_epoch {
                None => true,
                Some(v) => initiated_at_epoch
                    .checked_sub(v)
                    .is_some_and(|elapsed| elapsed >= prev.veto_cooldown_epochs),
            };
            let challenge_elapsed = completed_at_epoch
                .checked_sub(*initiated_at_epoch)
                .is_some_and(|elapsed| elapsed >= prev.recovery_delay_epochs);
            *prev_epoch == prev.epoch
                && prev.successor_commitment != Hash::ZERO
                && new_manifest.successor_commitment != Hash::ZERO
                && prev.epoch.checked_add(1) == Some(new_manifest.epoch)
                && new_manifest.prev_manifest_hash == Some(prev.manifest_hash)
                && !*vetoed
                && cooldown_ok
                && challenge_elapsed
                && prev.guardian_threshold >= 1
                && (verified.len() as u64) >= prev.guardian_threshold
                && has_mixed_guardian_classes(&prev.guardians, &verified)
                && root_manifest_sig_valid(oracle, new_manifest)
        }
    }
}

/// Detect equal-epoch conflicting signed root manifests against `st.known_root_manifests`.
#[must_use]
pub fn detect_root_equivocation<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    m: &RootManifest,
) -> Option<RootFaultEvidence> {
    if !root_manifest_sig_valid(oracle, m) {
        return None;
    }
    st.known_root_manifests
        .iter()
        .find(|existing| existing.epoch == m.epoch && existing.manifest_hash != m.manifest_hash)
        .map(|existing| RootFaultEvidence {
            epoch: m.epoch,
            manifest_hash1: existing.manifest_hash,
            manifest_hash2: m.manifest_hash,
            root_did: m.root_did,
        })
}

/// Deterministic root manifest ingestion mirroring `DaemonSpec.ingestRootManifest`.
#[must_use]
pub fn ingest_root_manifest<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    m: &RootManifest,
) -> (NodeState, Option<RootFaultEvidence>) {
    if let Some(ev) = detect_root_equivocation(oracle, st, m) {
        let mut next = st.clone();
        next.root_equivocated = true;
        return (next, Some(ev));
    }
    if root_manifest_sig_valid(oracle, m) && m.successor_commitment != Hash::ZERO {
        let mut next = st.clone();
        next.known_root_manifests.insert(0, m.clone());
        if m.epoch > st.active_root_epoch {
            next.active_root_epoch = m.epoch;
            next.active_manifest_hash = m.manifest_hash;
            next.active_successor_commitment = m.successor_commitment;
            next.recovery_pending = false;
        }
        return (next, None);
    }
    (st.clone(), None)
}

/// Apply an active-root-signed recovery veto mirroring `DaemonSpec.applyRecoveryVeto`.
#[must_use]
pub fn apply_recovery_veto<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    active_root_did: Did,
    v: &RecoveryVeto,
) -> (NodeState, Option<RootFaultEvidence>) {
    if st.recovery_pending
        && v.root_did == active_root_did
        && v.epoch == st.active_root_epoch
        && recovery_veto_sig_valid(oracle, v)
    {
        let ev = RootFaultEvidence {
            epoch: v.epoch,
            manifest_hash1: st.active_manifest_hash,
            manifest_hash2: v.target_manifest_hash,
            root_did: v.root_did,
        };
        let mut next = st.clone();
        next.recovery_pending = false;
        next.last_veto_epoch = Some(v.veto_checkpoint_epoch);
        return (next, Some(ev));
    }
    (st.clone(), None)
}
