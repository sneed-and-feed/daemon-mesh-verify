//! Opportunistic BLE/UWB-range CRDT anti-entropy gossip engine.
//!
//! Whenever two non-offline nodes come within `gossip_radius_m` (subject to
//! `sync_interval_ns`), they exchange signed revocations, equivocation
//! `FaultEvidence`, and known causal `EpochHeader`s, merging their local state via
//! `sim_core::merge_state` and `sim_core::ingest_epoch`.
//!
//! Revocation convergence half-life and Byzantine quarantine latency thus emerge
//! mechanistically from simulated 3D mobility encounters rather than hardcoded formulas.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sim_core::{
    Did, EpochHeader, FaultEvidence, Hash, ListOracle, NodeState, OracleEntry, RecoveryVeto,
    RootFaultEvidence, RootManifest, RootTransition, VerifyOracle, apply_recovery_veto,
    ingest_epoch, ingest_root_manifest, merge_state, valid_root_transition,
};

use crate::scheduler::NS_PER_SEC;

/// Opportunistic BLE/UWB-range CRDT anti-entropy gossip configuration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GossipConfig {
    pub gossip_radius_m: f64,
    pub sync_interval_ns: u64,
    pub wan_connected: bool,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            gossip_radius_m: 10.0,
            sync_interval_ns: 5_000_000_000,
            wan_connected: true,
        }
    }
}

/// Summary metrics emitted for a single peer-to-peer anti-entropy gossip exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipExchangeOutcome {
    pub time_ns: u64,
    pub peer_a: Did,
    pub peer_b: Did,
    pub exchanged_epochs: usize,
    pub newly_detected_faults: Vec<FaultEvidence>,
    pub state_changed: bool,
}

/// Per-node replicated gossip state wrapper around `sim_core::NodeState`.
#[derive(Debug, Clone)]
pub struct GossipNode {
    pub did: Did,
    pub state: NodeState,
    pub fault_evidence: Vec<FaultEvidence>,
    pub root_fault_evidence: Vec<RootFaultEvidence>,
    last_sync_ns: BTreeMap<Did, u64>,
}

impl GossipNode {
    #[must_use]
    pub fn new(did: Did, state: NodeState) -> Self {
        Self {
            did,
            state,
            fault_evidence: Vec::new(),
            root_fault_evidence: Vec::new(),
            last_sync_ns: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn can_sync_with(&self, peer: Did, now_ns: u64, sync_interval_ns: u64) -> bool {
        match self.last_sync_ns.get(&peer) {
            None => true,
            Some(&last) => now_ns.saturating_sub(last) >= sync_interval_ns,
        }
    }

    fn record_sync(&mut self, peer: Did, now_ns: u64) {
        self.last_sync_ns.insert(peer, now_ns);
    }
}

/// Replicated mesh gossip network over `BTreeMap<Did, GossipNode>` for deterministic ordering.
#[derive(Debug, Clone)]
pub struct GossipNetwork {
    pub config: GossipConfig,
    nodes: BTreeMap<Did, GossipNode>,
    oracle: ListOracle,
    total_exchanges: u64,
}

impl GossipNetwork {
    #[must_use]
    pub fn new(config: GossipConfig) -> Self {
        Self {
            config,
            nodes: BTreeMap::new(),
            oracle: ListOracle::default(),
            total_exchanges: 0,
        }
    }

    /// Insert or replace a node's initial `NodeState`.
    pub fn insert_node(&mut self, did: Did, state: NodeState) {
        self.nodes.insert(did, GossipNode::new(did, state));
    }

    /// Register a valid symbolic signature in the shared verification oracle.
    pub fn register_signature(&mut self, signer: Did, payload_hash: Hash) {
        let entry = OracleEntry {
            signer,
            payload_hash,
        };
        if !self.oracle.valid_sigs.contains(&entry) {
            self.oracle.valid_sigs.push(entry);
        }
    }

    #[must_use]
    pub const fn oracle(&self) -> &ListOracle {
        &self.oracle
    }

    #[must_use]
    pub fn node(&self, did: Did) -> Option<&GossipNode> {
        self.nodes.get(&did)
    }

    #[must_use]
    pub fn node_mut(&mut self, did: Did) -> Option<&mut GossipNode> {
        self.nodes.get_mut(&did)
    }

    #[must_use]
    pub fn nodes(&self) -> &BTreeMap<Did, GossipNode> {
        &self.nodes
    }

    #[must_use]
    pub const fn total_exchanges(&self) -> u64 {
        self.total_exchanges
    }

    /// Inject a revocation directly at a single origin node (e.g., owner's phone or hub).
    pub fn inject_revocation_at(
        &mut self,
        origin: Did,
        revoked_did: Option<Did>,
        revoked_cid: Option<Hash>,
        time_ns: u64,
    ) {
        if let Some(node) = self.nodes.get_mut(&origin) {
            node.state.local_clock = node.state.local_clock.max(time_ns / NS_PER_SEC);
            if let Some(d) = revoked_did
                && !node.state.revoked_dids.contains(&d)
            {
                node.state.revoked_dids.push(d);
            }
            if let Some(c) = revoked_cid
                && !node.state.revoked_cids.contains(&c)
            {
                node.state.revoked_cids.push(c);
            }
        }
    }

    /// Ingest a signed epoch header at a single node, returning any emitted `FaultEvidence`.
    pub fn ingest_epoch_at(&mut self, target: Did, epoch: &EpochHeader) -> Option<FaultEvidence> {
        let node = self.nodes.get_mut(&target)?;
        let (next_state, evidence) = ingest_epoch(&self.oracle, &node.state, epoch);
        node.state = next_state;
        if let Some(ev) = evidence
            && !node.fault_evidence.contains(&ev)
        {
            node.fault_evidence.push(ev);
        }
        evidence
    }

    /// Ingest a signed `RootManifest` at a single node via `sim_core::ingest_root_manifest`,
    /// returning any emitted `RootFaultEvidence` on equal-epoch conflict.
    pub fn ingest_root_manifest_at(
        &mut self,
        target: Did,
        manifest: &RootManifest,
    ) -> Option<RootFaultEvidence> {
        let node = self.nodes.get_mut(&target)?;
        let prev_epoch = node.state.active_root_epoch;
        let (mut next_state, evidence) = ingest_root_manifest(&self.oracle, &node.state, manifest);
        if evidence.is_none()
            && next_state.active_root_epoch > prev_epoch
            && !has_equal_epoch_conflict_at(
                &next_state.known_root_manifests,
                next_state.active_root_epoch,
            )
        {
            next_state.root_equivocated = false;
        }
        node.state = next_state;
        if let Some(ev) = evidence
            && !node.root_fault_evidence.contains(&ev)
        {
            node.root_fault_evidence.push(ev);
        }
        evidence
    }

    /// Validate and apply a `RootTransition` (`SuccessorReveal` or `GuardianRecovery`) at
    /// `target` via `sim_core::valid_root_transition`. Returns `true` iff the transition
    /// passed cryptographic, commitment/quorum, delay, and cooldown checks.
    pub fn apply_root_transition_at<F: Fn(Did) -> Hash>(
        &mut self,
        target: Did,
        prev: &RootManifest,
        tr: &RootTransition,
        commit_fn: F,
    ) -> bool {
        let Some(last_veto_epoch) = self
            .nodes
            .get(&target)
            .and_then(|n| n.state.last_veto_epoch)
        else {
            if !self.nodes.contains_key(&target) {
                return false;
            }
            if !valid_root_transition(&self.oracle, commit_fn, prev, None, tr) {
                return false;
            }
            let _ = self.ingest_root_manifest_at(target, tr.target_manifest());
            return true;
        };
        if !valid_root_transition(&self.oracle, commit_fn, prev, Some(last_veto_epoch), tr) {
            return false;
        }
        let _ = self.ingest_root_manifest_at(target, tr.target_manifest());
        true
    }

    /// Mark a guardian recovery challenge window as pending at `target`, starting at
    /// `start_checkpoint_epoch` (respecting any active veto cooldown).
    pub fn start_recovery_at(&mut self, target: Did, start_checkpoint_epoch: u64) -> bool {
        let Some(node) = self.nodes.get_mut(&target) else {
            return false;
        };
        if let Some(last_veto) = node.state.last_veto_epoch
            && start_checkpoint_epoch
                .checked_sub(last_veto)
                .is_none_or(|elapsed| elapsed < node.state.veto_cooldown_epochs)
        {
            return false;
        }
        node.state.recovery_pending = true;
        node.state.recovery_start_epoch = start_checkpoint_epoch;
        node.state.current_checkpoint_epoch = node
            .state
            .current_checkpoint_epoch
            .max(start_checkpoint_epoch);
        true
    }

    /// Apply an active-root-signed `RecoveryVeto` at `target` via `sim_core::apply_recovery_veto`.
    pub fn apply_recovery_veto_at(
        &mut self,
        target: Did,
        active_root_did: Did,
        veto: &RecoveryVeto,
    ) -> Option<RootFaultEvidence> {
        let node = self.nodes.get_mut(&target)?;
        let (next_state, evidence) =
            apply_recovery_veto(&self.oracle, &node.state, active_root_did, veto);
        node.state = next_state;
        if let Some(ev) = evidence
            && !node.root_fault_evidence.contains(&ev)
        {
            node.root_fault_evidence.push(ev);
        }
        evidence
    }

    /// Monotonically advance `current_checkpoint_epoch` across all nodes in the network.
    pub fn advance_checkpoint_epoch_all(&mut self, checkpoint_epoch: u64) {
        for node in self.nodes.values_mut() {
            node.state.current_checkpoint_epoch =
                node.state.current_checkpoint_epoch.max(checkpoint_epoch);
        }
    }

    /// Perform bidirectional CRDT anti-entropy gossip between `peer_a` and `peer_b` at `time_ns`.
    ///
    /// Exchanges:
    /// 1. CRDT lattice fields (`revoked_cids`, `revoked_dids`, `equivocators`, `local_clock`)
    ///    via `sim_core::merge_state`.
    /// 2. Known causal `EpochHeader`s via `sim_core::ingest_epoch` (mechanistically surfacing
    ///    any equivocation `FaultEvidence` when conflicting headers meet).
    /// 3. Recorded `FaultEvidence` proofs.
    pub fn exchange_pair(
        &mut self,
        time_ns: u64,
        peer_a: Did,
        peer_b: Did,
    ) -> Option<GossipExchangeOutcome> {
        if peer_a == peer_b {
            return None;
        }
        let can_a =
            self.nodes
                .get(&peer_a)?
                .can_sync_with(peer_b, time_ns, self.config.sync_interval_ns);
        let can_b =
            self.nodes
                .get(&peer_b)?
                .can_sync_with(peer_a, time_ns, self.config.sync_interval_ns);
        if !can_a && !can_b {
            return None;
        }

        let state_a_before = self.nodes.get(&peer_a)?.state.clone();
        let state_b_before = self.nodes.get(&peer_b)?.state.clone();
        let ev_a_before = self.nodes.get(&peer_a)?.fault_evidence.clone();
        let ev_b_before = self.nodes.get(&peer_b)?.fault_evidence.clone();
        let root_ev_a_before = self.nodes.get(&peer_a)?.root_fault_evidence.clone();
        let root_ev_b_before = self.nodes.get(&peer_b)?.root_fault_evidence.clone();

        let clock_sec = time_ns / NS_PER_SEC;
        let mut merged_a = merge_state(&state_a_before, &state_b_before);
        let mut merged_b = merge_state(&state_b_before, &state_a_before);
        merged_a.local_clock = merged_a.local_clock.max(clock_sec);
        merged_b.local_clock = merged_b.local_clock.max(clock_sec);

        let mut newly_detected_faults = Vec::new();
        let mut exchanged_epochs = 0usize;

        // Synchronize epoch headers in oldest-first order (known_epochs stores newest at index 0).
        let epochs_from_b: Vec<EpochHeader> =
            state_b_before.known_epochs.iter().rev().cloned().collect();
        let epochs_from_a: Vec<EpochHeader> =
            state_a_before.known_epochs.iter().rev().cloned().collect();

        for ep in &epochs_from_b {
            let already_present = merged_a
                .known_epochs
                .iter()
                .any(|k| k.root_hash == ep.root_hash);
            if !already_present {
                let (next, ev) = ingest_epoch(&self.oracle, &merged_a, ep);
                if next.known_epochs.len() > merged_a.known_epochs.len() || ev.is_some() {
                    exchanged_epochs += 1;
                }
                merged_a = next;
                if let Some(fault) = ev {
                    newly_detected_faults.push(fault);
                }
            }
        }

        for ep in &epochs_from_a {
            let already_present = merged_b
                .known_epochs
                .iter()
                .any(|k| k.root_hash == ep.root_hash);
            if !already_present {
                let (next, ev) = ingest_epoch(&self.oracle, &merged_b, ep);
                if next.known_epochs.len() > merged_b.known_epochs.len() || ev.is_some() {
                    exchanged_epochs += 1;
                }
                merged_b = next;
                if let Some(fault) = ev {
                    newly_detected_faults.push(fault);
                }
            }
        }

        // Synchronize owner-root manifests, equal-epoch equivocation detection, and
        // pending recovery / veto markers only when at least one peer carries root state
        // (preserving exact legacy behavior when `known_root_manifests` is empty).
        let mut newly_detected_root_faults = Vec::new();
        let has_root_activity = !state_a_before.known_root_manifests.is_empty()
            || !state_b_before.known_root_manifests.is_empty()
            || state_a_before.recovery_pending
            || state_b_before.recovery_pending
            || state_a_before.last_veto_epoch.is_some()
            || state_b_before.last_veto_epoch.is_some();

        if has_root_activity {
            // Preserve each peer's pre-exchange root_equivocated flag until manifests are
            // ingested so an older-epoch conflict does not overwrite a peer already on a
            // strictly higher verified epoch.
            merged_a.root_equivocated = state_a_before.root_equivocated;
            merged_b.root_equivocated = state_b_before.root_equivocated;

            let roots_from_b: Vec<RootManifest> = state_b_before
                .known_root_manifests
                .iter()
                .rev()
                .cloned()
                .collect();
            let roots_from_a: Vec<RootManifest> = state_a_before
                .known_root_manifests
                .iter()
                .rev()
                .cloned()
                .collect();

            for rm in &roots_from_b {
                let already_present = merged_a
                    .known_root_manifests
                    .iter()
                    .any(|k| k.epoch == rm.epoch && k.manifest_hash == rm.manifest_hash);
                if !already_present {
                    let prev_ep = merged_a.active_root_epoch;
                    let prev_eq = merged_a.root_equivocated;
                    let (mut next, ev) = ingest_root_manifest(&self.oracle, &merged_a, rm);
                    if let Some(rf) = ev {
                        // A historical conflict from an already-superseded epoch (< active_root_epoch)
                        // is still logged in root_fault_evidence without re-freezing a higher verified epoch.
                        if rf.epoch < next.active_root_epoch {
                            next.root_equivocated = prev_eq;
                        }
                        newly_detected_root_faults.push(rf);
                    } else if next.active_root_epoch > prev_ep
                        && !has_equal_epoch_conflict_at(
                            &next.known_root_manifests,
                            next.active_root_epoch,
                        )
                    {
                        next.root_equivocated = false;
                    }
                    merged_a = next;
                }
            }

            for rm in &roots_from_a {
                let already_present = merged_b
                    .known_root_manifests
                    .iter()
                    .any(|k| k.epoch == rm.epoch && k.manifest_hash == rm.manifest_hash);
                if !already_present {
                    let prev_ep = merged_b.active_root_epoch;
                    let prev_eq = merged_b.root_equivocated;
                    let (mut next, ev) = ingest_root_manifest(&self.oracle, &merged_b, rm);
                    if let Some(rf) = ev {
                        if rf.epoch < next.active_root_epoch {
                            next.root_equivocated = prev_eq;
                        }
                        newly_detected_root_faults.push(rf);
                    } else if next.active_root_epoch > prev_ep
                        && !has_equal_epoch_conflict_at(
                            &next.known_root_manifests,
                            next.active_root_epoch,
                        )
                    {
                        next.root_equivocated = false;
                    }
                    merged_b = next;
                }
            }

            // Reconcile pending recovery and active-root veto markers on matching active epoch.
            if merged_a.active_root_epoch == merged_b.active_root_epoch {
                let latest_veto = match (merged_a.last_veto_epoch, merged_b.last_veto_epoch) {
                    (Some(x), Some(y)) => Some(x.max(y)),
                    (Some(x), None) | (None, Some(x)) => Some(x),
                    (None, None) => None,
                };
                merged_a.last_veto_epoch = latest_veto;
                merged_b.last_veto_epoch = latest_veto;

                let earliest_pending = match (
                    merged_a
                        .recovery_pending
                        .then_some(merged_a.recovery_start_epoch),
                    merged_b
                        .recovery_pending
                        .then_some(merged_b.recovery_start_epoch),
                ) {
                    (Some(x), Some(y)) => Some(x.min(y)),
                    (Some(x), None) | (None, Some(x)) => Some(x),
                    (None, None) => None,
                };
                let unvetoed_pending =
                    earliest_pending.filter(|&start| latest_veto.is_none_or(|v| v < start));
                match unvetoed_pending {
                    Some(start) => {
                        merged_a.recovery_pending = true;
                        merged_a.recovery_start_epoch = start;
                        merged_b.recovery_pending = true;
                        merged_b.recovery_start_epoch = start;
                    }
                    None => {
                        merged_a.recovery_pending = false;
                        merged_b.recovery_pending = false;
                    }
                }
            }
        }

        // Re-merge equivocators discovered during epoch ingestion across both peers.
        let mut final_a = merge_state(&merged_a, &merged_b);
        let mut final_b = merge_state(&merged_b, &merged_a);
        if has_root_activity {
            let max_ep = final_a.active_root_epoch.max(final_b.active_root_epoch);
            let eq_at_max = (merged_a.root_equivocated
                && merged_a.active_root_epoch == max_ep
                && state_a_before.active_root_epoch >= state_b_before.active_root_epoch)
                || (merged_b.root_equivocated
                    && merged_b.active_root_epoch == max_ep
                    && state_b_before.active_root_epoch >= state_a_before.active_root_epoch)
                || newly_detected_root_faults
                    .iter()
                    .any(|rf| rf.epoch == max_ep);
            final_a.root_equivocated = eq_at_max;
            final_b.root_equivocated = eq_at_max;
        }

        // Merge fault evidence lists deterministically.
        let mut union_ev = ev_a_before;
        for ev in ev_b_before
            .into_iter()
            .chain(newly_detected_faults.iter().copied())
        {
            if !union_ev.contains(&ev) {
                union_ev.push(ev);
            }
        }

        let mut union_root_ev = root_ev_a_before;
        for ev in root_ev_b_before
            .into_iter()
            .chain(newly_detected_root_faults.iter().copied())
        {
            if !union_root_ev.contains(&ev) {
                union_root_ev.push(ev);
            }
        }

        let state_changed = final_a != state_a_before || final_b != state_b_before;

        if let Some(na) = self.nodes.get_mut(&peer_a) {
            na.state = final_a;
            na.fault_evidence.clone_from(&union_ev);
            na.root_fault_evidence.clone_from(&union_root_ev);
            na.record_sync(peer_b, time_ns);
        }
        if let Some(nb) = self.nodes.get_mut(&peer_b) {
            nb.state = final_b;
            nb.fault_evidence = union_ev;
            nb.root_fault_evidence = union_root_ev;
            nb.record_sync(peer_a, time_ns);
        }

        self.total_exchanges = self.total_exchanges.saturating_add(1);

        Some(GossipExchangeOutcome {
            time_ns,
            peer_a,
            peer_b,
            exchanged_epochs,
            newly_detected_faults,
            state_changed,
        })
    }

    /// Perform WAN-assisted global anti-entropy sync across all specified active peers
    /// when `self.config.wan_connected` is true.
    pub fn wan_broadcast_sync(&mut self, time_ns: u64, active_dids: &[Did]) {
        if !self.config.wan_connected || active_dids.len() < 2 {
            return;
        }
        let first = active_dids[0];
        for &other in &active_dids[1..] {
            let _ = self.exchange_pair(time_ns, first, other);
        }
        for &other in &active_dids[1..] {
            let _ = self.exchange_pair(time_ns, first, other);
        }
    }

    /// Fraction in `[0.0, 1.0]` of `population` that has absorbed `revoked_did` or `revoked_cid`.
    #[must_use]
    pub fn revocation_coverage(
        &self,
        population: &[Did],
        revoked_did: Option<Did>,
        revoked_cid: Option<Hash>,
    ) -> f64 {
        if population.is_empty() {
            return 0.0;
        }
        let mut covered = 0usize;
        for &did in population {
            if let Some(node) = self.nodes.get(&did) {
                let has_did = revoked_did.is_some_and(|d| node.state.revoked_dids.contains(&d));
                let has_cid = revoked_cid.is_some_and(|c| node.state.revoked_cids.contains(&c));
                if has_did || has_cid {
                    covered += 1;
                }
            }
        }
        covered as f64 / population.len() as f64
    }

    /// Fraction in `[0.0, 1.0]` of `population` that has quarantined `equivocator_did`.
    #[must_use]
    pub fn quarantine_coverage(&self, population: &[Did], equivocator_did: Did) -> f64 {
        if population.is_empty() {
            return 0.0;
        }
        let covered = population
            .iter()
            .filter(|&&did| {
                self.nodes
                    .get(&did)
                    .is_some_and(|n| n.state.equivocators.contains(&equivocator_did))
            })
            .count();
        covered as f64 / population.len() as f64
    }

    /// Fraction in `[0.0, 1.0]` of `population` that has advanced to at least `min_epoch`.
    #[must_use]
    pub fn root_epoch_coverage(&self, population: &[Did], min_epoch: u64) -> f64 {
        if population.is_empty() {
            return 0.0;
        }
        let covered = population
            .iter()
            .filter(|&&did| {
                self.nodes
                    .get(&did)
                    .is_some_and(|n| n.state.active_root_epoch >= min_epoch)
            })
            .count();
        covered as f64 / population.len() as f64
    }

    /// Fraction in `[0.0, 1.0]` of `population` that has detected owner-root equivocation.
    #[must_use]
    pub fn root_equivocation_coverage(&self, population: &[Did]) -> f64 {
        if population.is_empty() {
            return 0.0;
        }
        let covered = population
            .iter()
            .filter(|&&did| {
                self.nodes
                    .get(&did)
                    .is_some_and(|n| n.state.root_equivocated)
            })
            .count();
        covered as f64 / population.len() as f64
    }

    /// Check whether every node in `population` agrees on the CRDT set fields
    /// `(revoked_cids, revoked_dids, equivocators)`.
    #[must_use]
    pub fn is_crdt_converged(&self, population: &[Did]) -> bool {
        let mut iter = population.iter().filter_map(|d| self.nodes.get(d));
        let Some(first) = iter.next() else {
            return true;
        };
        let ref_cids: BTreeSet<Hash> = first.state.revoked_cids.iter().copied().collect();
        let ref_dids: BTreeSet<Did> = first.state.revoked_dids.iter().copied().collect();
        let ref_eqs: BTreeSet<Did> = first.state.equivocators.iter().copied().collect();

        iter.all(|n| {
            let cids: BTreeSet<Hash> = n.state.revoked_cids.iter().copied().collect();
            let dids: BTreeSet<Did> = n.state.revoked_dids.iter().copied().collect();
            let eqs: BTreeSet<Did> = n.state.equivocators.iter().copied().collect();
            cids == ref_cids && dids == ref_dids && eqs == ref_eqs
        })
    }
}

fn has_equal_epoch_conflict_at(manifests: &[RootManifest], epoch: u64) -> bool {
    let mut first_hash: Option<Hash> = None;
    for m in manifests {
        if m.epoch == epoch {
            match first_hash {
                None => first_hash = Some(m.manifest_hash),
                Some(h) if h != m.manifest_hash => return true,
                Some(_) => {}
            }
        }
    }
    false
}

/// Helper to check whether `oracle` verifies a given `(signer, payload_hash)`.
#[must_use]
pub fn oracle_has_sig<O: VerifyOracle + ?Sized>(
    oracle: &O,
    signer: Did,
    payload_hash: Hash,
) -> bool {
    oracle.verify(signer, payload_hash)
}
