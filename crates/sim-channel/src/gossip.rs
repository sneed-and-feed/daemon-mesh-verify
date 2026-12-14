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
    Did, EpochHeader, FaultEvidence, Hash, ListOracle, NodeState, OracleEntry, VerifyOracle,
    ingest_epoch, merge_state,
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
    last_sync_ns: BTreeMap<Did, u64>,
}

impl GossipNode {
    #[must_use]
    pub fn new(did: Did, state: NodeState) -> Self {
        Self {
            did,
            state,
            fault_evidence: Vec::new(),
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

        // Re-merge equivocators discovered during epoch ingestion across both peers.
        let final_a = merge_state(&merged_a, &merged_b);
        let final_b = merge_state(&merged_b, &merged_a);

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

        let state_changed = final_a != state_a_before || final_b != state_b_before;

        if let Some(na) = self.nodes.get_mut(&peer_a) {
            na.state = final_a;
            na.fault_evidence.clone_from(&union_ev);
            na.record_sync(peer_b, time_ns);
        }
        if let Some(nb) = self.nodes.get_mut(&peer_b) {
            nb.state = final_b;
            nb.fault_evidence = union_ev;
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

/// Helper to check whether `oracle` verifies a given `(signer, payload_hash)`.
#[must_use]
pub fn oracle_has_sig<O: VerifyOracle + ?Sized>(
    oracle: &O,
    signer: Did,
    payload_hash: Hash,
) -> bool {
    oracle.verify(signer, payload_hash)
}
