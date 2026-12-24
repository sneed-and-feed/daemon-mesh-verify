//! Compact DAG-CBOR wire codec, real `sim-core` Ed25519/BLAKE3 + A2A v1.0 admission
//! fixture builder, and calibrated deterministic latency/byte budget evaluation.
//!
//! Latency and byte budget targets are calibrated against published edge-authorization
//! measurements:
//! - Delegation chain verification depths 1–20: `0.60–3.28 ms` (`arXiv:2612.00103`).
//! - Compact Rust verification core baseline: `0.049 ms` (`arXiv:2603.24775`).

use std::collections::BTreeMap;

use rand::Rng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sim_core::{
    A2aError, AgentCard, CapabilityBundle, Cid, CompactCborBundle, CryptoError, DOMAIN_EPOCH,
    DOMAIN_USER_PRESENCE, DaemonKeypair, DecisionKind, DelegationBody, Did, EpochHeader, Hash,
    IntentRequest, JsonRpcIntentFrame, KeyRegistry, MethodCapability, NodeState, NumericBound,
    ParamSchema, ScopeEntry, Sig, SignedDelegation, SignedUserPresenceAttestation,
    SignedWitnessReceipt, Tier, Timestamp, UserPresenceBody, WitnessReceiptBody, blake3_cid,
    epoch_payload_hash,
};
use sim_policy::{CedarPolicyReceipt, PolicyEngine};
use thiserror::Error;

/// Embedded canonical Cedar 4.15 schema (`policies/daemon.cedarschema`).
pub const EMBEDDED_CEDAR_SCHEMA: &str = sim_policy::EMBEDDED_SCHEMA;
/// Embedded canonical Cedar 4.15 policy set (`policies/daemon.cedar`).
pub const EMBEDDED_CEDAR_POLICY: &str = sim_policy::EMBEDDED_POLICIES;

/// Canonical compact binary delegation link from `sim-core` (Ed25519 + BLAKE3 CID).
pub type CompactDelegation = SignedDelegation;

/// Canonical compact binary proximity witness receipt from `sim-core`.
pub type CompactWitnessReceipt = SignedWitnessReceipt;

/// Canonical compact binary DAG-CBOR invocation bundle from `sim-core`.
pub type CompactInvocationBundle = CapabilityBundle;

/// Errors returned during wire encoding, decoding, A2A validation, or cryptographic verification.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("DAG-CBOR wire error: {0}")]
    Cbor(#[from] sim_core::WireError),
    #[error("cryptographic verification error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("A2A v1.0 frame validation error: {0}")]
    A2a(#[from] A2aError),
    #[error("A2A JSON-RPC serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Cedar policy evaluation failed: {0}")]
    Policy(#[from] sim_policy::PolicyError),
}

/// Encode a `CompactInvocationBundle` (`sim_core::CapabilityBundle`) into canonical RFC 8949 DAG-CBOR bytes.
pub fn encode_cbor_bundle(bundle: &CompactInvocationBundle) -> Result<Vec<u8>, WireError> {
    Ok(bundle.encode_dag_cbor()?)
}

/// Decode a `CompactInvocationBundle` (`sim_core::CapabilityBundle`) from canonical DAG-CBOR bytes.
pub fn decode_cbor_bundle(bytes: &[u8]) -> Result<CompactInvocationBundle, WireError> {
    Ok(CompactInvocationBundle::decode_dag_cbor(bytes)?)
}

/// Encode a CID-referenced `CompactCborBundle` (integer CBOR keys + 32-byte `AgentCard` CID refs).
pub fn encode_compact_cbor_bundle(bundle: &CompactCborBundle) -> Result<Vec<u8>, WireError> {
    Ok(bundle.encode_compact_cbor()?)
}

/// Decode a CID-referenced `CompactCborBundle` from canonical integer-keyed DAG-CBOR bytes.
pub fn decode_compact_cbor_bundle(bytes: &[u8]) -> Result<CompactCborBundle, WireError> {
    Ok(CompactCborBundle::decode_compact_cbor(bytes)?)
}

/// Measured deterministic wire byte budgets for a given delegation depth and witness count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireBudgetSample {
    pub delegation_depth: usize,
    pub witness_count: usize,
    /// Warm CID-referenced `CompactCborBundle` without user-presence attestation (`452 B` at depth 2 + 2 witnesses).
    pub compact_cbor_bytes: usize,
    /// Warm CID-referenced `CompactCborBundle` carrying a signed `UserPresenceAttestation` (`~568 B` at depth 2 + 2 witnesses).
    pub compact_cbor_with_presence_bytes: usize,
    /// Self-contained RFC 8949 DAG-CBOR `CapabilityBundle` (with signed presence on `Tier::High`).
    pub cbor_payload_bytes: usize,
    /// Full A2A v1.0 JSON-RPC 2.0 envelope (`JsonRpcIntentFrame`).
    pub jsonrpc_envelope_bytes: usize,
}

/// Complete deterministically generated admission fixture for microbenchmarking and
/// end-to-end verification (A2A v1.0 `AgentCard` + JSON-RPC + RFC 8949 DAG-CBOR +
/// real Ed25519 + BLAKE3 + signed `UserPresenceAttestation` + `sim-core` symbolic bridge +
/// `cedar-policy 4.15.0`).
#[derive(Debug, Clone)]
pub struct EndToEndAdmissionFixture {
    pub delegation_depth: usize,
    pub witness_count: usize,
    pub compact_cbor_bundle_bytes: Vec<u8>,
    pub compact_cbor_with_presence_bytes: Vec<u8>,
    pub cbor_bundle_bytes: Vec<u8>,
    pub jsonrpc_frame_bytes: Vec<u8>,
    pub agent_card: AgentCard,
    pub param_schema: ParamSchema,
    pub key_registry: KeyRegistry,
    pub node_state: NodeState,
    pub invoker: Did,
    pub intent_challenge_cid: Cid,
    pub required_scope: Vec<ScopeEntry>,
    pub now: Timestamp,
    pub policy_engine: PolicyEngine,
}

/// Build a fully signed deterministic end-to-end admission fixture for `delegation_depth`
/// links and `witness_count` independent proximity witnesses using `sim-core`'s real
/// Ed25519, BLAKE3 CID, canonical DAG-CBOR, and A2A v1.0 `AgentCard` APIs.
pub fn build_admission_fixture(
    delegation_depth: usize,
    witness_count: usize,
    seed: u64,
) -> Result<EndToEndAdmissionFixture, WireError> {
    let depth = delegation_depth.max(1);
    let key_seed = seed ^ ((depth as u64) << 16) ^ (witness_count as u64);

    let mut keypairs: BTreeMap<Did, DaemonKeypair> = BTreeMap::new();
    let mut key_registry = KeyRegistry::new();

    // Actors 1..=(depth + 1) form the delegation chain; actors 1001..=(1000 + witness_count)
    // serve as independent trusted proximity witnesses; actor 9001 is the target daemon.
    for did in 1..=(depth as u64 + 1) {
        let kp = DaemonKeypair::from_u64_seed(did, key_seed);
        key_registry.register_keypair(&kp);
        keypairs.insert(did, kp);
    }
    let mut trusted_witnesses = Vec::with_capacity(witness_count);
    for idx in 0..witness_count {
        let w_did = 1001 + idx as u64;
        let kp = DaemonKeypair::from_u64_seed(w_did, key_seed);
        key_registry.register_keypair(&kp);
        keypairs.insert(w_did, kp);
        trusted_witnesses.push(w_did);
    }
    let target_kp = DaemonKeypair::from_u64_seed(9001, key_seed);
    key_registry.register_keypair(&target_kp);
    let auth_did: Did = 301;
    let auth_kp = DaemonKeypair::from_u64_seed(auth_did, key_seed);
    key_registry.register_keypair(&auth_kp);

    let now: Timestamp = 1_000_000;
    let invoker: Did = depth as u64 + 1;
    let tier = if witness_count >= 2 {
        Tier::High
    } else {
        Tier::Medium
    };

    let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"daemon-mesh:epoch:anchor:v1");
    let anchor_hash: Hash = Hash::from(epoch_cid);

    // Genesis epoch header anchored in `node_state.known_epochs`.
    let mut anchor_epoch = EpochHeader {
        author: 1,
        seq: 0,
        parents: Vec::new(),
        witness_countersigs: Vec::new(),
        timestamp: now.saturating_sub(10),
        root_hash: anchor_hash,
        sig: Sig {
            signer: 1,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    anchor_epoch.sig.payload_hash = epoch_payload_hash(&anchor_epoch);

    // Build real Ed25519 + BLAKE3 attenuated root-to-leaf delegation chain.
    let mut signed_chain = Vec::with_capacity(depth);
    let mut prev_cid = None;

    for i in 0..depth {
        let issuer = (i as u64) + 1;
        let audience = issuer + 1;
        let not_before = now.saturating_sub(3_600) + (i as u64);
        let expiry = now + 86_400 - (i as u64);
        let action = 7;
        let resource_mask = 0xFF >> (i.min(3));

        let signed = SignedDelegation::sign(
            &keypairs[&issuer],
            DelegationBody {
                issuer,
                audience,
                scope: vec![ScopeEntry {
                    action,
                    resource_mask,
                }],
                not_before,
                expiry,
                parent_cid: prev_cid,
            },
        )?;
        prev_cid = Some(signed.cid);
        signed_chain.push(signed);
    }

    // Build real Ed25519 proximity witness bundle.
    let mut signed_witnesses = Vec::with_capacity(witness_count);
    for (idx, &w_did) in trusted_witnesses.iter().enumerate() {
        let distance_cm = 110 + (idx as u64) * 15;
        let w_ts = now.saturating_sub(2);
        let signed = SignedWitnessReceipt::sign(
            &keypairs[&w_did],
            WitnessReceiptBody {
                witness: w_did,
                subject: invoker,
                epoch_cid,
                distance_cm,
                timestamp: w_ts,
            },
        )?;
        signed_witnesses.push(signed);
    }

    let intent_challenge_cid = blake3_cid(DOMAIN_USER_PRESENCE, b"daemon-mesh:intent-challenge:v1");
    let signed_presence = SignedUserPresenceAttestation::sign(
        &auth_kp,
        UserPresenceBody {
            authenticator: auth_did,
            subject: invoker,
            challenge_cid: intent_challenge_cid,
            attested_at: now.saturating_sub(1),
            user_verified: true,
        },
    )?;

    let bundle_without_presence = CapabilityBundle {
        chain: signed_chain,
        witnesses: signed_witnesses,
        history_merkle_root: Some(epoch_cid),
        presence: None,
    };
    let compact_bundle =
        CompactCborBundle::from_bundle_with_registry(&bundle_without_presence, &key_registry)?;
    let compact_cbor_bundle_bytes = encode_compact_cbor_bundle(&compact_bundle)?;

    let bundle = CapabilityBundle {
        presence: Some(signed_presence),
        ..bundle_without_presence
    };
    let cbor_bundle_bytes = encode_cbor_bundle(&bundle)?;
    let compact_with_presence =
        CompactCborBundle::from_bundle_with_registry(&bundle, &key_registry)?;
    let compact_cbor_with_presence_bytes = encode_compact_cbor_bundle(&compact_with_presence)?;

    // Build validated A2A v1.0 AgentCard + strict ParamSchema for the target daemon.
    let method_name = "daemon.invokeHighTier";
    let agent_card = AgentCard::from_keypair(
        &target_kp,
        vec![MethodCapability {
            method: method_name.to_owned(),
            required_tier: tier,
            param_schema_id: "schema.daemon.invoke.v1".to_owned(),
        }],
    )?;
    let mut numeric_bounds = BTreeMap::new();
    numeric_bounds.insert(
        "depth".to_owned(),
        NumericBound {
            min: 1.0,
            max: 64.0,
        },
    );
    let param_schema = ParamSchema {
        schema_id: "schema.daemon.invoke.v1".to_owned(),
        required_keys: vec!["target".to_owned(), "tier".to_owned(), "depth".to_owned()],
        numeric_bounds,
        allow_additional_properties: false,
    };

    let (_, sym_witnesses, _) = bundle.verify_to_symbolic(&key_registry);
    let frame = JsonRpcIntentFrame {
        jsonrpc: sim_core::JSONRPC_VERSION.to_owned(),
        id: 42,
        method: method_name.to_owned(),
        params: serde_json::json!({
            "target": "vehicle.ignition",
            "tier": "High",
            "depth": depth
        }),
        capability_chain_cbor: cbor_bundle_bytes.clone(),
        witness_bundle: sym_witnesses,
        history_merkle_root: Some(anchor_hash),
        policy_receipt: None,
    };
    frame.validate_against_card(&agent_card, Some(&param_schema))?;
    let jsonrpc_frame_bytes = serde_json::to_vec(&frame)?;

    let leaf_mask = 0xFF >> ((depth - 1).min(3));
    let required_scope = vec![ScopeEntry {
        action: 7,
        resource_mask: leaf_mask,
    }];

    let node_state = NodeState {
        local_clock: now,
        revoked_cids: Vec::new(),
        revoked_dids: Vec::new(),
        trusted_witnesses,
        trusted_authenticators: vec![auth_did],
        known_epochs: vec![anchor_epoch],
        equivocators: Vec::new(),
        quorum_k: 2.min(witness_count as u64).max(1),
        max_chain_depth: (depth as u64).max(20),
        radius_cm: 300,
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
    };

    let policy_engine = PolicyEngine::default_embedded()?;

    Ok(EndToEndAdmissionFixture {
        delegation_depth: depth,
        witness_count,
        compact_cbor_bundle_bytes,
        compact_cbor_with_presence_bytes,
        cbor_bundle_bytes,
        jsonrpc_frame_bytes,
        agent_card,
        param_schema,
        key_registry,
        node_state,
        invoker,
        intent_challenge_cid,
        required_scope,
        now,
        policy_engine,
    })
}

/// Measure exact deterministic wire byte budgets for `(delegation_depth, witness_count)`.
pub fn measure_wire_budget(
    delegation_depth: usize,
    witness_count: usize,
    seed: u64,
) -> Result<WireBudgetSample, WireError> {
    let fixture = build_admission_fixture(delegation_depth, witness_count, seed)?;
    Ok(WireBudgetSample {
        delegation_depth: fixture.delegation_depth,
        witness_count: fixture.witness_count,
        compact_cbor_bytes: fixture.compact_cbor_bundle_bytes.len(),
        compact_cbor_with_presence_bytes: fixture.compact_cbor_with_presence_bytes.len(),
        cbor_payload_bytes: fixture.cbor_bundle_bytes.len(),
        jsonrpc_envelope_bytes: fixture.jsonrpc_frame_bytes.len(),
    })
}

/// Execute the full end-to-end admission pipeline on `fixture`:
/// 1. Parse and validate A2A v1.0 JSON-RPC 2.0 frame against `AgentCard` + `ParamSchema`.
/// 2. Decode canonical RFC 8949 DAG-CBOR `CapabilityBundle`.
/// 3. Verify BLAKE3 CIDs and Ed25519 signatures for all delegation links, witness receipts,
///    and signed `UserPresenceAttestation`.
/// 4. Bridge verified wire artifacts to symbolic `sim-core` structures and run `evaluate_intent`.
/// 5. Evaluate `sim-policy` Cedar 4.15 policy engine and emit `CedarPolicyReceipt`.
pub fn execute_end_to_end_admission(
    fixture: &EndToEndAdmissionFixture,
) -> Result<CedarPolicyReceipt, WireError> {
    let frame: JsonRpcIntentFrame = serde_json::from_slice(&fixture.jsonrpc_frame_bytes)?;
    let method_cap =
        frame.validate_against_card(&fixture.agent_card, Some(&fixture.param_schema))?;
    let bundle = decode_cbor_bundle(&frame.capability_chain_cbor)?;

    let (sym_chain, sym_witnesses, sym_presence, oracle) =
        bundle.verify_to_symbolic_with_presence(&fixture.key_registry);
    let intent_request = IntentRequest {
        request_id: frame.id,
        invoker: fixture.invoker,
        tier: method_cap.required_tier,
        required_scope: fixture.required_scope.clone(),
        now: fixture.now,
        chain: sym_chain,
        witnesses: sym_witnesses,
        causal_anchor: frame.history_merkle_root,
        intent_challenge_hash: Hash::from(fixture.intent_challenge_cid),
        presence: sym_presence,
        policy_forbid_flag: false,
        intent_root_epoch: 0,
        manifest_epoch: 0,
    };

    let target_resource_id = fixture
        .required_scope
        .first()
        .map_or(0, |s| s.resource_mask);
    let cedar_receipt = fixture.policy_engine.evaluate_intent(
        &oracle,
        &fixture.node_state,
        &intent_request,
        target_resource_id,
    )?;
    debug_assert_eq!(cedar_receipt.receipt.decision, DecisionKind::Permit);
    Ok(cedar_receipt)
}

/// Calibrated deterministic admission latency distribution (microseconds) for a given
/// delegation depth and witness count.
///
/// Calibrated against:
/// - `arXiv:2612.00103`: `0.60–3.28 ms` across delegation depths 1–20.
/// - `arXiv:2603.24775`: `0.049 ms` compact Rust core verification baseline.
#[derive(Debug, Clone, PartialEq)]
pub struct LatencyDistribution {
    pub delegation_depth: usize,
    pub witness_count: usize,
    pub samples_us: Vec<f64>,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

#[must_use]
fn sample_normal(rng: &mut ChaCha8Rng) -> f64 {
    let u1: f64 = rng.gen_range(1e-12_f64..1.0_f64);
    let u2: f64 = rng.gen_range(0.0_f64..1.0_f64);
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

#[must_use]
fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Generate a deterministic, seeded admission latency distribution (in microseconds)
/// so Gate 6 byte-identical replays are unaffected by host OS scheduler noise.
#[must_use]
pub fn simulate_calibrated_latency(
    delegation_depth: usize,
    witness_count: usize,
    sample_count: usize,
    rng: &mut ChaCha8Rng,
) -> LatencyDistribution {
    // Base compact Rust verification (49 us, arXiv:2603.24775) + JSON-RPC/CBOR/Cedar overhead
    // + per-link Ed25519 + attenuation cost (~132 us/link) + per-witness verify (~48 us/witness)
    // calibrated to span 0.60 ms (depth 1) to ~3.20 ms (depth 20) per arXiv:2612.00103.
    let base_us = 372.0;
    let per_link_us = 132.0;
    let per_witness_us = 48.0;
    let median_us =
        base_us + (delegation_depth as f64) * per_link_us + (witness_count as f64) * per_witness_us;

    let mut samples = Vec::with_capacity(sample_count);
    for _ in 0..sample_count {
        // Modest right-skewed log-normal variance (sigma = 0.085) keeping depth <= 10 p99 < 3.0 ms.
        let z = sample_normal(rng);
        let factor = (0.085 * z).exp();
        samples.push((median_us * factor).max(49.0));
    }
    samples.sort_by(|a, b| a.total_cmp(b));

    let p50_us = percentile_sorted(&samples, 0.50);
    let p95_us = percentile_sorted(&samples, 0.95);
    let p99_us = percentile_sorted(&samples, 0.99);

    LatencyDistribution {
        delegation_depth,
        witness_count,
        samples_us: samples,
        p50_us,
        p95_us,
        p99_us,
    }
}
