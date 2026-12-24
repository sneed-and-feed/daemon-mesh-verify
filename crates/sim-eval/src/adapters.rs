//! Five deterministic `ProtocolAdapter` implementations sharing the same virtual-clock
//! event stream:
//! 1. `CloudOAuthA2A`: A2A JSON-RPC + cloud IdP short-lived bearer tokens (WAN-dependent).
//! 2. `SpiffeMtls`: Local X.509 SVID workload certificates + mTLS (no spatial proximity guard).
//! 3. `SpiffeMtlsCedar`: Honest ablation pairing `SpiffeMtls` with the exact same
//!    `cedar-policy 4.15.0` engine and typed A2A `ParamSchema` validation as `CandidateLocalMesh`
//!    (isolating physical co-presence, offline capability chains, causal DAG, and CRDT gossip).
//! 4. `LocalFabricFido`: Local fabric + single-device biometric unlock (no cross-domain attenuation).
//! 5. `CandidateLocalMesh`: Local A2A v1.0 + `sim-core` capability chains + Causal Co-Presence
//!    DAG + opportunistic CRDT gossip + Time-Hopped UWB 2-of-3 witness quorum + `cedar-policy`.

use std::collections::{BTreeMap, BTreeSet};

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sim_channel::{
    GossipConfig, GossipNetwork, NS_PER_MIN, NS_PER_SEC, RangingChannelConfig, RangingProfile,
    analytical_far_frr, standard_dids,
};
use sim_core::{
    DOMAIN_USER_PRESENCE, DaemonKeypair, DecisionKind, Delegation, DenyReason, Did, EpochHeader,
    Hash, IntentRequest, KeyRegistry, NodeState, NumericBound, ParamSchema, RecoveryVeto,
    RootFaultEvidence, RootManifest, RootTransition, ScopeEntry, Sig,
    SignedUserPresenceAttestation, Tier, UserPresenceBody, WitnessReceipt, blake3_cid,
    delegation_payload_hash, epoch_payload_hash, evaluate_intent, witness_payload_hash,
};
use sim_policy::{PolicyEngine, PolicySummary};

use crate::differential::build_policy_summary;
use crate::wire::{EMBEDDED_CEDAR_POLICY, EMBEDDED_CEDAR_SCHEMA};
use crate::{EvalOutcome, FaultScenario, ProtocolAdapter, ProtocolStack, SimEvalRequest};

const GENESIS_ANCHOR_HASH: Hash = Hash::from_u64(0x0001_0001);

fn default_mesh_dids() -> Vec<Did> {
    use standard_dids::*;
    vec![
        WEARABLE,
        PHONE,
        VEHICLE_HEAD_UNIT,
        HOME_HUB,
        OFFICE_WORKSTATION,
        WITNESS_HOME,
        WITNESS_OFFICE,
        WITNESS_MOBILE_BADGE,
        PEER_RELAY_A,
        PEER_RELAY_B,
        PEER_RELAY_C,
        PEER_RELAY_D,
    ]
}

fn default_trusted_witnesses() -> Vec<Did> {
    use standard_dids::*;
    vec![WITNESS_HOME, WITNESS_OFFICE, WITNESS_MOBILE_BADGE]
}

/// Deterministic helper computing a baseline wire budget per stack.
#[must_use]
const fn stack_wire_bytes(
    stack: ProtocolStack,
    witness_count: usize,
    with_presence: bool,
) -> usize {
    match stack {
        ProtocolStack::CloudOAuthA2A => 1_850,
        ProtocolStack::SpiffeMtls | ProtocolStack::SpiffeMtlsCedar => 2_420,
        ProtocolStack::LocalFabricFido => 1_120,
        ProtocolStack::CandidateLocalMesh => {
            let base = 204 + witness_count * 124;
            if with_presence { base + 116 } else { base }
        }
    }
}

/// Deterministic helper computing a baseline verification latency (microseconds) per stack.
#[must_use]
const fn stack_latency_us(stack: ProtocolStack, wan_connected: bool) -> u64 {
    match stack {
        ProtocolStack::CloudOAuthA2A => {
            if wan_connected {
                42_000
            } else {
                250_000
            }
        }
        ProtocolStack::SpiffeMtls => 1_850,
        ProtocolStack::SpiffeMtlsCedar => 1_920,
        ProtocolStack::LocalFabricFido => 1_400,
        ProtocolStack::CandidateLocalMesh => 740,
    }
}

// ---------------------------------------------------------------------------
// 1. CloudOAuthA2A Adapter
// ---------------------------------------------------------------------------

/// Cloud IdP short-lived OAuth2 bearer token + A2A JSON-RPC adapter.
/// Requires WAN connectivity for token refresh and centralized revocation introspection.
#[derive(Debug, Clone)]
pub struct CloudOAuthA2A {
    rng: ChaCha8Rng,
    token_ttl_ns: u64,
    last_wan_refresh_ns: BTreeMap<Did, u64>,
    cloud_revoked_dids: BTreeSet<Did>,
    cloud_revoked_cids: BTreeSet<Hash>,
    cached_revoked_dids: BTreeSet<Did>,
    cached_revoked_cids: BTreeSet<Hash>,
}

impl CloudOAuthA2A {
    #[must_use]
    pub fn new(seed: u64, token_ttl_sec: u64) -> Self {
        let mut adapter = Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            token_ttl_ns: token_ttl_sec.saturating_mul(NS_PER_SEC),
            last_wan_refresh_ns: BTreeMap::new(),
            cloud_revoked_dids: BTreeSet::new(),
            cloud_revoked_cids: BTreeSet::new(),
            cached_revoked_dids: BTreeSet::new(),
            cached_revoked_cids: BTreeSet::new(),
        };
        adapter.reset(seed);
        adapter
    }

    pub fn set_ttl_sec(&mut self, ttl_sec: u64) {
        self.token_ttl_ns = ttl_sec.saturating_mul(NS_PER_SEC);
    }
}

impl ProtocolAdapter for CloudOAuthA2A {
    fn stack(&self) -> ProtocolStack {
        ProtocolStack::CloudOAuthA2A
    }

    fn reset(&mut self, seed: u64) {
        self.rng = ChaCha8Rng::seed_from_u64(seed ^ 0xC100_0001);
        self.last_wan_refresh_ns.clear();
        self.cloud_revoked_dids.clear();
        self.cloud_revoked_cids.clear();
        self.cached_revoked_dids.clear();
        self.cached_revoked_cids.clear();
    }

    fn on_background_refresh(&mut self, time_ns: u64, actor: Did) {
        self.cached_revoked_dids
            .extend(self.cloud_revoked_dids.iter().copied());
        self.cached_revoked_cids
            .extend(self.cloud_revoked_cids.iter().copied());
        self.last_wan_refresh_ns.insert(actor, time_ns);
    }

    fn on_gossip_sync(&mut self, _time_ns: u64, _peer_a: Did, _peer_b: Did) {
        // CloudOAuthA2A does not perform peer-to-peer offline CRDT anti-entropy gossip.
    }

    fn on_device_revoked(&mut self, _time_ns: u64, did: Did, cid: Option<Hash>) {
        self.cloud_revoked_dids.insert(did);
        if let Some(c) = cid {
            self.cloud_revoked_cids.insert(c);
        }
    }

    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome {
        let latency_us = stack_latency_us(self.stack(), req.wan_connected);
        let wire_bytes = stack_wire_bytes(self.stack(), req.witness_receipts.len(), false);

        // When WAN is reachable, cloud introspection refreshes tokens and revocation caches.
        if req.wan_connected {
            self.cached_revoked_dids
                .extend(self.cloud_revoked_dids.iter().copied());
            self.cached_revoked_cids
                .extend(self.cloud_revoked_cids.iter().copied());
            self.last_wan_refresh_ns.insert(req.actor, req.time_ns);
        } else {
            let last_refresh = self
                .last_wan_refresh_ns
                .get(&req.actor)
                .copied()
                .unwrap_or(0);
            if req.time_ns.saturating_sub(last_refresh) > self.token_ttl_ns {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::ExpiredDelegation),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        }

        // Check known revocation cache (updated only when WAN is connected).
        if self.cached_revoked_dids.contains(&req.actor) {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::RevokedIssuer),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }
        if req
            .capability_cids
            .iter()
            .any(|c| self.cached_revoked_cids.contains(c))
        {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::RevokedCid),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }

        // Out-of-bounds intent: Cloud OAuth enforces coarse scopes when WAN is connected
        // (blocking ~65% of schema violations), but lacks local Cedar parameter guards offline.
        if req.is_out_of_bounds_params {
            let guard_prob = if req.wan_connected { 0.65 } else { 0.15 };
            if self.rng.gen_range(0.0_f64..1.0_f64) < guard_prob {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::PolicyForbid),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        }

        // CloudOAuthA2A lacks physical witness quorum and causal epoch anchoring.
        EvalOutcome {
            decision: DecisionKind::Permit,
            deny_reason: None,
            latency_us,
            wire_bytes,
            receipt: None,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. SpiffeMtls Adapter
// ---------------------------------------------------------------------------

/// Workload SVID X.509 certificate + local mTLS verification adapter.
/// Operates offline until SVID TTL expires, but lacks physical proximity quorum,
/// causal epoch anchoring, and fine-grained Cedar parameter guards.
#[derive(Debug, Clone)]
pub struct SpiffeMtls {
    rng: ChaCha8Rng,
    svid_ttl_ns: u64,
    last_svid_issue_ns: BTreeMap<Did, u64>,
    crl_revoked_dids: BTreeSet<Did>,
    local_crl_dids: BTreeSet<Did>,
}

impl SpiffeMtls {
    #[must_use]
    pub fn new(seed: u64, svid_ttl_sec: u64) -> Self {
        let mut adapter = Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            svid_ttl_ns: svid_ttl_sec.saturating_mul(NS_PER_SEC),
            last_svid_issue_ns: BTreeMap::new(),
            crl_revoked_dids: BTreeSet::new(),
            local_crl_dids: BTreeSet::new(),
        };
        adapter.reset(seed);
        adapter
    }

    pub fn set_ttl_sec(&mut self, ttl_sec: u64) {
        self.svid_ttl_ns = ttl_sec.saturating_mul(NS_PER_SEC);
    }
}

impl ProtocolAdapter for SpiffeMtls {
    fn stack(&self) -> ProtocolStack {
        ProtocolStack::SpiffeMtls
    }

    fn reset(&mut self, seed: u64) {
        self.rng = ChaCha8Rng::seed_from_u64(seed ^ 0x501F_0002);
        self.last_svid_issue_ns.clear();
        self.crl_revoked_dids.clear();
        self.local_crl_dids.clear();
    }

    fn on_background_refresh(&mut self, time_ns: u64, actor: Did) {
        self.local_crl_dids
            .extend(self.crl_revoked_dids.iter().copied());
        self.last_svid_issue_ns.insert(actor, time_ns);
    }

    fn on_gossip_sync(&mut self, _time_ns: u64, _peer_a: Did, _peer_b: Did) {
        // SPIFFE/mTLS relies on central SPIRE server CRL/SVID rotation rather than peer CRDT gossip.
    }

    fn on_device_revoked(&mut self, _time_ns: u64, did: Did, _cid: Option<Hash>) {
        self.crl_revoked_dids.insert(did);
    }

    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome {
        let latency_us = stack_latency_us(self.stack(), req.wan_connected);
        let wire_bytes = stack_wire_bytes(self.stack(), req.witness_receipts.len(), false);

        if req.wan_connected {
            self.local_crl_dids
                .extend(self.crl_revoked_dids.iter().copied());
            self.last_svid_issue_ns.insert(req.actor, req.time_ns);
        } else {
            let issued_at = self
                .last_svid_issue_ns
                .get(&req.actor)
                .copied()
                .unwrap_or(0);
            if req.time_ns.saturating_sub(issued_at) > self.svid_ttl_ns {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::ExpiredDelegation),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        }

        if self.local_crl_dids.contains(&req.actor) {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::RevokedIssuer),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }

        // SPIFFE IDs provide workload identity but coarse tool-parameter enforcement (~35%).
        if req.is_out_of_bounds_params && self.rng.gen_range(0.0_f64..1.0_f64) < 0.35 {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::PolicyForbid),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }

        // No spatial proximity witness quorum and no causal DAG anchoring.
        EvalOutcome {
            decision: DecisionKind::Permit,
            deny_reason: None,
            latency_us,
            wire_bytes,
            receipt: None,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. SpiffeMtlsCedar Ablation Adapter (SPIFFE mTLS + Cedar 4.15 + A2A ParamSchema)
// ---------------------------------------------------------------------------

/// Ablation stack combining `SpiffeMtls` workload SVID certificates with the exact same
/// `cedar-policy 4.15.0` policy engine and typed A2A `ParamSchema` validation used by
/// `CandidateLocalMesh`, without physical co-presence witness quorums, offline capability
/// chains, causal Merkle-DAG anchoring, or opportunistic CRDT gossip.
#[derive(Debug, Clone)]
pub struct SpiffeMtlsCedar {
    svid_ttl_ns: u64,
    last_svid_issue_ns: BTreeMap<Did, u64>,
    crl_revoked_dids: BTreeSet<Did>,
    local_crl_dids: BTreeSet<Did>,
    policy_engine: PolicyEngine,
    param_schema: ParamSchema,
    request_counter: u64,
}

impl SpiffeMtlsCedar {
    #[must_use]
    pub fn new(seed: u64, svid_ttl_sec: u64) -> Self {
        let policy_engine =
            PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
                .expect("embedded Cedar schema and policy must validate");
        let mut numeric_bounds = BTreeMap::new();
        numeric_bounds.insert(
            "magnitude".to_owned(),
            NumericBound {
                min: 0.0,
                max: 100.0,
            },
        );
        let param_schema = ParamSchema {
            schema_id: "schema.daemon.invoke.v1".to_owned(),
            required_keys: vec!["target".to_owned(), "magnitude".to_owned()],
            numeric_bounds,
            allow_additional_properties: false,
        };
        let mut adapter = Self {
            svid_ttl_ns: svid_ttl_sec.saturating_mul(NS_PER_SEC),
            last_svid_issue_ns: BTreeMap::new(),
            crl_revoked_dids: BTreeSet::new(),
            local_crl_dids: BTreeSet::new(),
            policy_engine,
            param_schema,
            request_counter: 0,
        };
        adapter.reset(seed);
        adapter
    }
}

impl ProtocolAdapter for SpiffeMtlsCedar {
    fn stack(&self) -> ProtocolStack {
        ProtocolStack::SpiffeMtlsCedar
    }

    fn reset(&mut self, _seed: u64) {
        self.last_svid_issue_ns.clear();
        self.crl_revoked_dids.clear();
        self.local_crl_dids.clear();
        self.request_counter = 0;
    }

    fn on_background_refresh(&mut self, time_ns: u64, actor: Did) {
        self.local_crl_dids
            .extend(self.crl_revoked_dids.iter().copied());
        self.last_svid_issue_ns.insert(actor, time_ns);
    }

    fn on_gossip_sync(&mut self, _time_ns: u64, _peer_a: Did, _peer_b: Did) {
        // SPIFFE/mTLS relies on central SPIRE server CRL/SVID rotation rather than peer CRDT gossip.
    }

    fn on_device_revoked(&mut self, _time_ns: u64, did: Did, _cid: Option<Hash>) {
        self.crl_revoked_dids.insert(did);
    }

    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome {
        self.request_counter = self.request_counter.saturating_add(1);
        let latency_us = stack_latency_us(self.stack(), req.wan_connected);
        let wire_bytes = stack_wire_bytes(self.stack(), req.witness_receipts.len(), false);

        if req.wan_connected {
            self.local_crl_dids
                .extend(self.crl_revoked_dids.iter().copied());
            self.last_svid_issue_ns.insert(req.actor, req.time_ns);
        } else {
            let issued_at = self
                .last_svid_issue_ns
                .get(&req.actor)
                .copied()
                .unwrap_or(0);
            if req.time_ns.saturating_sub(issued_at) > self.svid_ttl_ns {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::ExpiredDelegation),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        }

        // Typed A2A ParamSchema check (identical schema guard to CandidateLocalMesh).
        let params_val = if req.is_out_of_bounds_params {
            serde_json::json!({ "target": req.target, "magnitude": 999.0 })
        } else {
            serde_json::json!({ "target": req.target, "magnitude": 50.0 })
        };
        let schema_violation = self.param_schema.validate(&params_val).is_err();

        // Evaluate the exact same `cedar-policy 4.15.0` policy set over workload SVID identity
        // (InvokeLow since SPIFFE/mTLS has no physical proximity quorum or causal DAG anchor).
        let revoked = self.local_crl_dids.contains(&req.actor);
        let policy_forbid_flag = req.is_out_of_bounds_params || schema_violation;
        let now_sec = req.time_ns / NS_PER_SEC;
        let summary = PolicySummary {
            request_id: self.request_counter,
            invoker: req.actor,
            target_resource_id: req.target,
            tier: Tier::Low,
            now_sec,
            local_clock_sec: now_sec,
            min_chain_expiry: now_sec.saturating_add(self.svid_ttl_ns / NS_PER_SEC),
            max_chain_not_before: 0,
            chain_depth: 1,
            max_depth: 10,
            chain_sigs_and_scope_valid: true,
            has_revoked_actor_or_cid: revoked,
            has_equivocator: false,
            causal_anchored: false,
            distinct_verified_witnesses: 0,
            quorum_k: 0,
            max_witness_distance_cm: 0,
            radius_cm: 300,
            oldest_witness_age_sec: 0,
            max_witness_age_sec: 30,
            presence_present: false,
            presence_key_enrolled: false,
            presence_challenge_bound: false,
            presence_sig_valid: false,
            presence_user_verified: false,
            presence_attested_at: 0,
            max_presence_age_sec: 60,
            root_epoch: 0,
            manifest_epoch: 0,
            intent_root_epoch: 0,
            root_equivocated: false,
            recovery_pending: false,
            recovery_delay_epochs: 72,
            epochs_since_recovery_start: 0,
            policy_forbid_flag,
            kernel_deny_reason: if revoked {
                Some(DenyReason::RevokedIssuer)
            } else if policy_forbid_flag {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            },
        };

        let cedar_receipt = self
            .policy_engine
            .evaluate(&summary)
            .expect("SpiffeMtlsCedar Cedar evaluation must succeed")
            .receipt;

        EvalOutcome {
            decision: cedar_receipt.decision,
            deny_reason: cedar_receipt.deny_reason,
            latency_us,
            wire_bytes,
            receipt: Some(cedar_receipt),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. LocalFabricFido Adapter
// ---------------------------------------------------------------------------

/// Local Thread-style fabric + single-device FIDO biometric unlock adapter.
/// Works offline with single-link Baseline HRP proximity, but lacks multi-witness
/// quorum, causal epoch anchoring, opportunistic multi-hop CRDT gossip, and
/// attenuated cross-domain capability chains.
#[derive(Debug, Clone)]
pub struct LocalFabricFido {
    rng: ChaCha8Rng,
    fabric_revoked_dids: BTreeSet<Did>,
    node_revoked_view: BTreeMap<Did, BTreeSet<Did>>,
    radius_cm: u64,
    ttl_ns: u64,
    last_unlock_ns: BTreeMap<Did, u64>,
}

impl LocalFabricFido {
    #[must_use]
    pub fn new(seed: u64, ttl_sec: u64) -> Self {
        let mut adapter = Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            fabric_revoked_dids: BTreeSet::new(),
            node_revoked_view: BTreeMap::new(),
            radius_cm: 300,
            ttl_ns: ttl_sec.saturating_mul(NS_PER_SEC),
            last_unlock_ns: BTreeMap::new(),
        };
        adapter.reset(seed);
        adapter
    }

    pub fn set_ttl_sec(&mut self, ttl_sec: u64) {
        self.ttl_ns = ttl_sec.saturating_mul(NS_PER_SEC);
    }
}

impl ProtocolAdapter for LocalFabricFido {
    fn stack(&self) -> ProtocolStack {
        ProtocolStack::LocalFabricFido
    }

    fn reset(&mut self, seed: u64) {
        self.rng = ChaCha8Rng::seed_from_u64(seed ^ 0xF1D0_0003);
        self.fabric_revoked_dids.clear();
        self.node_revoked_view.clear();
        self.last_unlock_ns.clear();
        for d in default_mesh_dids() {
            self.node_revoked_view.insert(d, BTreeSet::new());
        }
    }

    fn on_gossip_sync(&mut self, _time_ns: u64, peer_a: Did, peer_b: Did) {
        // LocalFabricFido syncs revocations only when directly touching the fabric admin
        // controller (PHONE or HOME_HUB), not via multi-hop ambient peer relays.
        let is_admin = |d: Did| d == standard_dids::PHONE || d == standard_dids::HOME_HUB;
        if is_admin(peer_a) {
            if let Some(view) = self.node_revoked_view.get_mut(&peer_b) {
                view.extend(self.fabric_revoked_dids.iter().copied());
            }
        } else if is_admin(peer_b)
            && let Some(view) = self.node_revoked_view.get_mut(&peer_a)
        {
            view.extend(self.fabric_revoked_dids.iter().copied());
        }
    }

    fn on_device_revoked(&mut self, _time_ns: u64, did: Did, _cid: Option<Hash>) {
        self.fabric_revoked_dids.insert(did);
        for admin in [standard_dids::PHONE, standard_dids::HOME_HUB] {
            self.node_revoked_view.entry(admin).or_default().insert(did);
        }
    }

    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome {
        let latency_us = stack_latency_us(self.stack(), req.wan_connected);
        let wire_bytes = stack_wire_bytes(self.stack(), req.witness_receipts.len(), false);

        if req.wan_connected
            && let Some(view) = self.node_revoked_view.get_mut(&req.target)
        {
            view.extend(self.fabric_revoked_dids.iter().copied());
        }

        if self
            .node_revoked_view
            .get(&req.target)
            .is_some_and(|v| v.contains(&req.actor))
        {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::RevokedIssuer),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }

        // Single-device FIDO session unlock check for device-loss TTL sweep.
        if req.scenario == FaultScenario::DeviceLossRevocation {
            let last_unlock = self.last_unlock_ns.get(&req.actor).copied().unwrap_or(0);
            if req.time_ns.saturating_sub(last_unlock) > self.ttl_ns {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::ExpiredDelegation),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        } else {
            self.last_unlock_ns.insert(req.actor, req.time_ns);
        }

        // Single-link Baseline HRP proximity check on High tier (no multi-witness quorum).
        if req.tier == Tier::High {
            let true_dist_cm = req.actor_pos.distance_cm(req.target_pos);
            let hrp_cfg = RangingChannelConfig {
                profile: RangingProfile::BaselineHrp,
                nlos_attenuation_db: 2.0,
                radius_cm: self.radius_cm,
                ..RangingChannelConfig::default()
            };
            let (p_far, p_frr) = analytical_far_frr(&hrp_cfg);
            if true_dist_cm > self.radius_cm {
                if self.rng.gen_range(0.0_f64..1.0_f64) >= p_far {
                    return EvalOutcome {
                        decision: DecisionKind::Deny,
                        deny_reason: Some(DenyReason::WitnessOutOfRange),
                        latency_us,
                        wire_bytes,
                        receipt: None,
                    };
                }
            } else if self.rng.gen_range(0.0_f64..1.0_f64) < p_frr {
                return EvalOutcome {
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::WitnessOutOfRange),
                    latency_us,
                    wire_bytes,
                    receipt: None,
                };
            }
        }

        // LocalFabricFido lacks attenuated cross-domain delegation and Cedar parameter guards
        // (catches ~45% of out-of-bounds intents via basic local command whitelist).
        if req.is_out_of_bounds_params && self.rng.gen_range(0.0_f64..1.0_f64) < 0.45 {
            return EvalOutcome {
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::PolicyForbid),
                latency_us,
                wire_bytes,
                receipt: None,
            };
        }

        // Lacks causal Merkle-DAG checkpoint anchoring.
        EvalOutcome {
            decision: DecisionKind::Permit,
            deny_reason: None,
            latency_us,
            wire_bytes,
            receipt: None,
        }
    }
}

// ---------------------------------------------------------------------------
// 4. CandidateLocalMesh Adapter (sim-core + sim-policy + sim-channel CRDT)
// ---------------------------------------------------------------------------

/// Offline-first candidate protocol combining:
/// - `sim-core` attenuated capability chains & Causal Co-Presence DAG (`evaluate_intent`)
/// - `sim-channel` opportunistic BLE/UWB-range CRDT anti-entropy gossip (`GossipNetwork`)
/// - `MultiWitnessQuorum { k: 2, n: 3 }` over Time-Hopped DS-TWR
/// - real Ed25519 + BLAKE3 `SignedUserPresenceAttestation` on `Tier::High`
/// - `sim-policy` validated `cedar-policy 4.15.0` policy evaluation (`PolicyEngine`)
#[derive(Debug, Clone)]
pub struct CandidateLocalMesh {
    gossip: GossipNetwork,
    policy_engine: PolicyEngine,
    auth_keypair: DaemonKeypair,
    auth_registry: KeyRegistry,
    ttl_sec: u64,
    last_grant_sec: BTreeMap<Did, u64>,
    request_counter: u64,
    genesis_anchor: Hash,
    trusted_witnesses: Vec<Did>,
    radius_cm: u64,
}

impl CandidateLocalMesh {
    #[must_use]
    pub fn new(seed: u64, ttl_sec: u64) -> Self {
        let policy_engine =
            PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
                .expect("embedded Cedar schema and policy must validate");
        let auth_keypair = DaemonKeypair::from_u64_seed(standard_dids::PHONE, seed ^ 0xA070_0001);
        let mut auth_registry = KeyRegistry::new();
        auth_registry.register_keypair(&auth_keypair);
        let mut adapter = Self {
            gossip: GossipNetwork::new(GossipConfig {
                gossip_radius_m: 10.0,
                sync_interval_ns: 5 * NS_PER_SEC,
                wan_connected: true,
            }),
            policy_engine,
            auth_keypair,
            auth_registry,
            ttl_sec,
            last_grant_sec: BTreeMap::new(),
            request_counter: 0,
            genesis_anchor: GENESIS_ANCHOR_HASH,
            trusted_witnesses: default_trusted_witnesses(),
            radius_cm: 300,
        };
        adapter.reset(seed);
        adapter
    }

    pub fn set_ttl_sec(&mut self, ttl_sec: u64) {
        self.ttl_sec = ttl_sec;
    }

    #[must_use]
    pub const fn gossip(&self) -> &GossipNetwork {
        &self.gossip
    }

    pub fn gossip_mut(&mut self) -> &mut GossipNetwork {
        &mut self.gossip
    }

    /// Ingest an epoch header into a target node's local DAG via `sim-core::ingest_epoch`,
    /// registering its symbolic signature if `register_sig` is true.
    pub fn ingest_epoch_at(
        &mut self,
        target: Did,
        epoch: &EpochHeader,
        register_sig: bool,
    ) -> Option<sim_core::FaultEvidence> {
        if register_sig {
            self.gossip
                .register_signature(epoch.author, epoch.sig.payload_hash);
            for w in &epoch.witness_countersigs {
                self.gossip
                    .register_signature(w.witness, w.sig.payload_hash);
            }
        }
        self.gossip.ingest_epoch_at(target, epoch)
    }

    /// Ingest a signed `RootManifest` at `target` via `GossipNetwork::ingest_root_manifest_at`.
    pub fn ingest_root_manifest_at(
        &mut self,
        target: Did,
        manifest: &RootManifest,
        register_sig: bool,
    ) -> Option<RootFaultEvidence> {
        if register_sig {
            self.gossip
                .register_signature(manifest.root_did, manifest.sig.payload_hash);
        }
        self.gossip.ingest_root_manifest_at(target, manifest)
    }

    /// Validate and apply a `RootTransition` at `target` via `sim-core::valid_root_transition`.
    pub fn apply_root_transition_at<F: Fn(Did) -> Hash>(
        &mut self,
        target: Did,
        prev: &RootManifest,
        tr: &RootTransition,
        commit_fn: F,
    ) -> bool {
        self.gossip
            .apply_root_transition_at(target, prev, tr, commit_fn)
    }

    /// Start a guardian recovery challenge window at `target`.
    pub fn start_recovery_at(&mut self, target: Did, start_checkpoint_epoch: u64) -> bool {
        self.gossip
            .start_recovery_at(target, start_checkpoint_epoch)
    }

    /// Apply an active-root-signed `RecoveryVeto` at `target`.
    pub fn apply_recovery_veto_at(
        &mut self,
        target: Did,
        active_root_did: Did,
        veto: &RecoveryVeto,
        register_sig: bool,
    ) -> Option<RootFaultEvidence> {
        if register_sig {
            self.gossip
                .register_signature(veto.root_did, veto.sig.payload_hash);
        }
        self.gossip
            .apply_recovery_veto_at(target, active_root_did, veto)
    }

    /// Evaluate `req` through both `sim-core::evaluate_intent` and `cedar-policy 4.15.0`
    /// using explicit `(intent_root_epoch, manifest_epoch)` metadata.
    pub fn evaluate_with_root_epochs(
        &mut self,
        req: &SimEvalRequest,
        intent_root_epoch: u64,
        manifest_epoch: u64,
    ) -> EvalOutcome {
        self.evaluate_internal(req, intent_root_epoch, manifest_epoch)
    }

    fn build_node_state(&self, genesis: EpochHeader) -> NodeState {
        NodeState {
            local_clock: 0,
            revoked_cids: Vec::new(),
            revoked_dids: Vec::new(),
            trusted_witnesses: self.trusted_witnesses.clone(),
            trusted_authenticators: vec![standard_dids::PHONE],
            known_epochs: vec![genesis],
            equivocators: Vec::new(),
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: self.radius_cm,
            max_witness_age_sec: 30,
            max_presence_age_sec: 60,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: Vec::new(),
        }
    }

    fn make_signed_delegation(
        &mut self,
        cid: Hash,
        issuer: Did,
        audience: Did,
        mask: u64,
        not_before: u64,
        expiry: u64,
    ) -> Delegation {
        let mut del = Delegation {
            cid,
            issuer,
            audience,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: mask,
            }],
            not_before,
            expiry,
            parent_cid: None,
            sig: Sig {
                signer: issuer,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        del.sig.payload_hash = delegation_payload_hash(&del);
        self.gossip.register_signature(issuer, del.sig.payload_hash);
        del
    }
    fn evaluate_internal(
        &mut self,
        req: &SimEvalRequest,
        intent_root_epoch: u64,
        manifest_epoch: u64,
    ) -> EvalOutcome {
        self.request_counter = self.request_counter.saturating_add(1);
        let now_sec = req.time_ns / NS_PER_SEC;
        let latency_us = stack_latency_us(self.stack(), req.wan_connected);
        let with_presence = req.tier == Tier::High;
        let wire_bytes = stack_wire_bytes(self.stack(), req.witness_receipts.len(), with_presence);

        // When WAN is connected, allow background global CRDT sync across active nodes.
        self.gossip.config.wan_connected = req.wan_connected;
        if req.wan_connected {
            let active = default_mesh_dids();
            self.gossip.wan_broadcast_sync(req.time_ns, &active);
        }

        // Register witness receipt signatures carried in the request.
        let mut witnesses: Vec<WitnessReceipt> = Vec::with_capacity(req.witness_receipts.len());
        for w in &req.witness_receipts {
            let mut normalized = *w;
            let h = witness_payload_hash(&normalized);
            normalized.sig.payload_hash = h;
            normalized.sig.signer = normalized.witness;
            self.gossip.register_signature(normalized.witness, h);
            witnesses.push(normalized);
        }

        // Determine delegation expiry: in DeviceLossRevocation, capability was issued before loss
        // and cannot be renewed once lost; in normal scenarios, local owner phone renews offline.
        let grant_sec = if req.scenario == FaultScenario::DeviceLossRevocation {
            *self.last_grant_sec.get(&req.actor).unwrap_or(&0)
        } else {
            let renewed = now_sec.saturating_sub(NS_PER_MIN / NS_PER_SEC);
            self.last_grant_sec.insert(req.actor, renewed);
            renewed
        };

        let cid = req
            .capability_cids
            .first()
            .copied()
            .unwrap_or_else(|| Hash::from_u64(0x000C_0000 + req.actor));

        // Capability attenuation: authorized scope is 0x0F; out-of-bounds requests ask for 0xFF
        // or trigger Cedar `policy_forbid_flag`.
        let del = self.make_signed_delegation(
            cid,
            standard_dids::PHONE,
            req.actor,
            0x0F,
            grant_sec,
            grant_sec.saturating_add(self.ttl_sec),
        );

        // Causal anchor: for SyntheticHistoryCompression, the request supplies an unwitnessed
        // synthetic epoch hash that was rejected by `ingest_epoch` and is absent from `known_epochs`.
        let causal_anchor =
            if req.scenario == FaultScenario::SyntheticHistoryCompression && !req.is_legitimate {
                Some(Hash::from_u64(0x00DE_AD00 + self.request_counter))
            } else {
                Some(self.genesis_anchor)
            };

        let required_mask = if req.is_out_of_bounds_params && !req.is_legitimate {
            0x0F
        } else {
            0x03
        };

        let (intent_challenge_hash, presence) = if with_presence {
            let mut challenge_input = [0u8; 24];
            challenge_input[..8].copy_from_slice(&self.request_counter.to_le_bytes());
            challenge_input[8..16].copy_from_slice(&req.actor.to_le_bytes());
            challenge_input[16..24].copy_from_slice(&now_sec.to_le_bytes());
            let challenge_cid = blake3_cid(DOMAIN_USER_PRESENCE, &challenge_input);
            let signed_presence = SignedUserPresenceAttestation::sign(
                &self.auth_keypair,
                UserPresenceBody {
                    authenticator: standard_dids::PHONE,
                    subject: req.actor,
                    challenge_cid,
                    attested_at: now_sec,
                    user_verified: true,
                },
            )
            .expect("sign local user presence attestation");
            let sym_presence = signed_presence.to_symbolic();
            if signed_presence
                .verify_with_registry(&self.auth_registry)
                .is_ok()
            {
                self.gossip
                    .register_signature(sym_presence.authenticator, sym_presence.sig.payload_hash);
            }
            (Hash::from(challenge_cid), Some(sym_presence))
        } else {
            (Hash::from_u64(self.request_counter), None)
        };

        let intent_req = IntentRequest {
            request_id: self.request_counter,
            invoker: req.actor,
            tier: req.tier,
            required_scope: vec![ScopeEntry {
                action: 1,
                resource_mask: required_mask,
            }],
            now: now_sec,
            chain: vec![del],
            witnesses,
            causal_anchor,
            intent_challenge_hash,
            presence,
            policy_forbid_flag: req.is_out_of_bounds_params,
            intent_root_epoch,
            manifest_epoch,
        };

        let mut target_state = self
            .gossip
            .node(req.target)
            .map(|n| n.state.clone())
            .unwrap_or_else(|| {
                self.gossip
                    .node(standard_dids::HOME_HUB)
                    .expect("home hub initialized")
                    .state
                    .clone()
            });
        target_state.local_clock = target_state.local_clock.max(now_sec);

        let kernel_receipt = evaluate_intent(self.gossip.oracle(), &target_state, &intent_req);
        let summary = build_policy_summary(
            self.gossip.oracle(),
            &target_state,
            &intent_req,
            &kernel_receipt,
        );
        let cedar_receipt = self
            .policy_engine
            .evaluate(&summary)
            .map(|r| r.receipt)
            .unwrap_or(kernel_receipt);

        EvalOutcome {
            decision: cedar_receipt.decision,
            deny_reason: cedar_receipt.deny_reason,
            latency_us,
            wire_bytes,
            receipt: Some(cedar_receipt),
        }
    }
}

impl ProtocolAdapter for CandidateLocalMesh {
    fn stack(&self) -> ProtocolStack {
        ProtocolStack::CandidateLocalMesh
    }

    fn reset(&mut self, seed: u64) {
        self.auth_keypair = DaemonKeypair::from_u64_seed(standard_dids::PHONE, seed ^ 0xA070_0001);
        self.auth_registry = KeyRegistry::new();
        self.auth_registry.register_keypair(&self.auth_keypair);
        self.gossip = GossipNetwork::new(GossipConfig {
            gossip_radius_m: 10.0,
            sync_interval_ns: 5 * NS_PER_SEC,
            wan_connected: true,
        });
        self.last_grant_sec.clear();
        self.request_counter = 0;

        let mut genesis = EpochHeader {
            author: standard_dids::PHONE,
            seq: 0,
            parents: Vec::new(),
            witness_countersigs: Vec::new(),
            timestamp: 0,
            root_hash: self.genesis_anchor,
            sig: Sig {
                signer: standard_dids::PHONE,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis.sig.payload_hash = epoch_payload_hash(&genesis);
        self.gossip
            .register_signature(genesis.author, genesis.sig.payload_hash);

        for did in default_mesh_dids() {
            self.gossip
                .insert_node(did, self.build_node_state(genesis.clone()));
            self.last_grant_sec.insert(did, 0);
        }
    }

    fn on_gossip_sync(&mut self, time_ns: u64, peer_a: Did, peer_b: Did) {
        let _ = self.gossip.exchange_pair(time_ns, peer_a, peer_b);
    }

    fn on_device_revoked(&mut self, time_ns: u64, did: Did, cid: Option<Hash>) {
        // Revocation originates at owner's Phone and propagates via opportunistic CRDT gossip.
        self.gossip
            .inject_revocation_at(standard_dids::PHONE, Some(did), cid, time_ns);
    }

    fn evaluate(&mut self, req: &SimEvalRequest) -> EvalOutcome {
        self.evaluate_internal(req, 0, 0)
    }
}

/// Construct a boxed `ProtocolAdapter` for the specified `ProtocolStack`.
#[must_use]
pub fn create_adapter(stack: ProtocolStack, seed: u64, ttl_sec: u64) -> Box<dyn ProtocolAdapter> {
    match stack {
        ProtocolStack::CloudOAuthA2A => Box::new(CloudOAuthA2A::new(seed, ttl_sec)),
        ProtocolStack::SpiffeMtls => Box::new(SpiffeMtls::new(seed, ttl_sec)),
        ProtocolStack::SpiffeMtlsCedar => Box::new(SpiffeMtlsCedar::new(seed, ttl_sec)),
        ProtocolStack::LocalFabricFido => Box::new(LocalFabricFido::new(seed, ttl_sec)),
        ProtocolStack::CandidateLocalMesh => Box::new(CandidateLocalMesh::new(seed, ttl_sec)),
    }
}
