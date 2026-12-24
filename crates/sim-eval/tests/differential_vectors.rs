//! Gate 5a: Differential Verification & Real Cryptographic Binding Bridge Integration Test.
//!
//! 1. `gate_5a_lean_rust_cedar_differential_parity`:
//!    Loads `vectors/lean_golden_vectors.json` (conforming to `vectors/vector_schema.json`)
//!    exported by Lean 4 `DaemonSpec.ExportVectors` and asserts:
//!    - `>= 500` golden test vectors present.
//!    - **100% exact parity** on both `Decision` AND canonical `DenyReason` across BOTH
//!      Rust `sim-core` (`admit` / `evaluate_intent`) AND Cedar `sim-policy` (`PolicyEngine`).
//!
//! 2. `gate_5a_real_ed25519_blake3_crypto_binding_bridge`:
//!    Constructs real Ed25519-signed + BLAKE3-CID `CapabilityBundle`s (and compact
//!    CID-referenced `CompactCborBundle`s), runs them end-to-end through
//!    `CapabilityBundle::verify_to_symbolic` -> `sim_core::evaluate_intent` ->
//!    `cedar-policy 4.15.0` WITHOUT skipping digest verification or re-signing tampered
//!    payloads, asserting 100% `Decision` + `DenyReason` parity across all cases.

//! 3. `gate_5a_v006_envelope_and_session_automata_differential_parity`:
//!    Loads `vectors/v006_protocol_vectors.json` (conforming to `vectors/v006_protocol_schema.json`)
//!    exported by Lean 4.36 `DaemonSpec.ExportProtocolVectors` and asserts 100% differential parity
//!    against `mesh-codec` for every blinded gossip envelope, `DAEMON_AUTH_ALPN` hydration session,
//!    and `DAEMON_WITNESS_ALPN` timed echo session vector.

use std::fs;
use std::path::PathBuf;

use mesh_codec::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_TAG_BYTES,
    BLINDED_GOSSIP_WIRE_BYTES, open_with_primitives, seal_padded_with_primitives,
    seal_with_primitives,
};
use mesh_codec::session::{
    AuthSessionEvent, AuthSessionMachine, AuthSessionState, WitnessOutcome, WitnessSessionEvent,
    WitnessSessionMachine, WitnessSessionState,
};
use serde::Deserialize;
use sim_core::{
    CapabilityBundle, CompactCborBundle, DOMAIN_EPOCH, DOMAIN_USER_PRESENCE, DaemonKeypair,
    DecisionKind, DelegationBody, DenyReason, EpochHeader, GuardianApprovalBody, GuardianClass,
    GuardianEntry, Hash, IntentRequest, KeyRegistry, ListOracle, NodeState, OracleEntry,
    RecoveryVetoBody, RootManifestBody, ScopeEntry, Sig, SignedDelegation, SignedGuardianApproval,
    SignedRecoveryVeto, SignedRootManifest, SignedUserPresenceAttestation, SignedWitnessReceipt,
    Tier, UserPresenceBody, WitnessReceiptBody, apply_recovery_veto, blake3_cid,
    compute_successor_commitment, epoch_payload_hash, evaluate_intent, ingest_root_manifest,
    verify_successor_commitment,
};
use sim_eval::{
    EMBEDDED_CEDAR_POLICY, EMBEDDED_CEDAR_SCHEMA, load_vector_suite, verify_vector_suite,
};
use sim_policy::PolicyEngine;

fn resolve_golden_vectors_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../vectors/lean_golden_vectors.json"),
        PathBuf::from("../vectors/lean_golden_vectors.json"),
        PathBuf::from("vectors/lean_golden_vectors.json"),
    ];
    for p in &candidates {
        if p.exists() {
            return p.clone();
        }
    }
    candidates[0].clone()
}

#[test]
fn gate_5a_lean_rust_cedar_differential_parity() {
    let vectors_path = resolve_golden_vectors_path();
    let suite = load_vector_suite(&vectors_path).unwrap_or_else(|err| {
        panic!(
            "Gate 5a failed to load Lean golden vectors from `{}`: {err}\n\
             (Generate via `cd lean && lake exe export_vectors ../vectors/lean_golden_vectors.json`)",
            vectors_path.display()
        )
    });

    let engine = PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
        .expect("policies/daemon.cedarschema and policies/daemon.cedar must validate strictly");

    let report = verify_vector_suite(&suite, &engine, 620).unwrap_or_else(|err| {
        panic!("Gate 5a differential parity check failed: {err}");
    });
    assert_eq!(
        report.total_vectors, 632,
        "expected 632 v0.0.5 Lean golden vectors, got {}",
        report.total_vectors
    );
    assert_eq!(
        report.distinct_deny_reasons, 23,
        "expected all 23 canonical DenyReason variants in golden vectors, got {}",
        report.distinct_deny_reasons
    );

    println!(
        "Gate 5a PASS: verified {} Lean golden vectors (permit={}, deny={}, distinct_deny_reasons={}) with 100% parity across sim-core and sim-policy",
        report.total_vectors, report.permit_count, report.deny_count, report.distinct_deny_reasons
    );
}

#[test]
fn gate_5a_real_ed25519_blake3_crypto_binding_bridge() {
    let engine = PolicyEngine::from_str_pair(EMBEDDED_CEDAR_SCHEMA, EMBEDDED_CEDAR_POLICY)
        .expect("embedded Cedar schema and policy must validate");

    // Deterministic real Ed25519 keys for root (1), delegate (2), witnesses (101, 102),
    // enrolled authenticator (301), and unenrolled authenticator (399).
    let seed = 2026_1215u64;
    let kp_root = DaemonKeypair::from_u64_seed(1, seed);
    let kp_mid = DaemonKeypair::from_u64_seed(2, seed);
    let kp_w1 = DaemonKeypair::from_u64_seed(101, seed);
    let kp_w2 = DaemonKeypair::from_u64_seed(102, seed);
    let kp_auth = DaemonKeypair::from_u64_seed(301, seed);
    let kp_unenrolled_auth = DaemonKeypair::from_u64_seed(399, seed);

    let mut registry = KeyRegistry::new();
    registry.register_keypair(&kp_root);
    registry.register_keypair(&kp_mid);
    registry.register_keypair(&kp_w1);
    registry.register_keypair(&kp_w2);
    registry.register_keypair(&kp_auth);
    registry.register_keypair(&kp_unenrolled_auth);

    let now = 1_000_000u64;
    let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"daemon-mesh/gate-5a/crypto-bridge-anchor");
    let anchor_hash = Hash::from(epoch_cid);
    let intent_challenge_cid = blake3_cid(
        DOMAIN_USER_PRESENCE,
        b"daemon-mesh/gate-5a/intent-challenge",
    );

    let mut genesis = EpochHeader {
        author: 1,
        seq: 0,
        parents: vec![],
        witness_countersigs: vec![],
        timestamp: now - 20,
        root_hash: anchor_hash,
        sig: Sig {
            signer: 1,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    genesis.sig.payload_hash = epoch_payload_hash(&genesis);

    let base_state = NodeState {
        local_clock: now,
        revoked_cids: vec![],
        revoked_dids: vec![],
        trusted_witnesses: vec![101, 102],
        trusted_authenticators: vec![301],
        known_epochs: vec![genesis],
        equivocators: vec![],
        quorum_k: 2,
        max_chain_depth: 5,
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
        known_root_manifests: vec![],
    };

    // Real Ed25519 + BLAKE3 depth-2 attenuated chain: 1 -> 2 -> 3
    let d1 = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 7,
                resource_mask: 0x0F,
            }],
            not_before: now - 100,
            expiry: now + 600,
            parent_cid: None,
        },
    )
    .expect("sign root delegation");
    let d2 = SignedDelegation::sign(
        &kp_mid,
        DelegationBody {
            issuer: 2,
            audience: 3,
            scope: vec![ScopeEntry {
                action: 7,
                resource_mask: 0x07,
            }],
            not_before: now - 50,
            expiry: now + 500,
            parent_cid: Some(d1.cid),
        },
    )
    .expect("sign leaf delegation");

    let w1 = SignedWitnessReceipt::sign(
        &kp_w1,
        WitnessReceiptBody {
            witness: 101,
            subject: 3,
            epoch_cid,
            distance_cm: 115,
            timestamp: now - 3,
        },
    )
    .expect("sign witness 1");
    let w2 = SignedWitnessReceipt::sign(
        &kp_w2,
        WitnessReceiptBody {
            witness: 102,
            subject: 3,
            epoch_cid,
            distance_cm: 135,
            timestamp: now - 2,
        },
    )
    .expect("sign witness 2");

    let valid_presence = SignedUserPresenceAttestation::sign(
        &kp_auth,
        UserPresenceBody {
            authenticator: 301,
            subject: 3,
            challenge_cid: intent_challenge_cid,
            attested_at: now - 1,
            user_verified: true,
        },
    )
    .expect("sign enrolled user presence");

    let bundle_without_presence = CapabilityBundle {
        chain: vec![d1.clone(), d2.clone()],
        witnesses: vec![w1.clone(), w2],
        history_merkle_root: Some(epoch_cid),
        presence: None,
    };

    let valid_bundle = CapabilityBundle {
        presence: Some(valid_presence.clone()),
        ..bundle_without_presence.clone()
    };

    // Verify wire round-trips (self-contained DAG-CBOR + warm CompactCborBundle without & with presence).
    let dag_cbor_bytes = valid_bundle.encode_dag_cbor().expect("encode DAG-CBOR");
    let decoded_full = CapabilityBundle::decode_dag_cbor(&dag_cbor_bytes).expect("decode DAG-CBOR");
    assert_eq!(decoded_full, valid_bundle);

    let compact_no_presence =
        CompactCborBundle::from_bundle_with_registry(&bundle_without_presence, &registry)
            .expect("build CompactCborBundle without presence");
    let compact_bytes = compact_no_presence
        .encode_compact_cbor()
        .expect("encode CompactCbor");
    assert!(
        compact_bytes.len() < 480,
        "warm CompactCborBundle without presence exceeded 480 B: {} B",
        compact_bytes.len()
    );
    let expanded_compact = CompactCborBundle::decode_compact_cbor(&compact_bytes)
        .expect("decode CompactCbor")
        .verify_with_registry(&registry)
        .expect("verify CompactCbor");
    assert_eq!(expanded_compact, bundle_without_presence);

    let compact_with_presence =
        CompactCborBundle::from_bundle_with_registry(&valid_bundle, &registry)
            .expect("build CompactCborBundle with presence");
    let compact_with_presence_bytes = compact_with_presence
        .encode_compact_cbor()
        .expect("encode CompactCbor with presence");
    assert!(
        compact_with_presence_bytes.len() < 600,
        "warm CompactCborBundle with signed presence exceeded 600 B: {} B",
        compact_with_presence_bytes.len()
    );
    let expanded_compact_wp = CompactCborBundle::decode_compact_cbor(&compact_with_presence_bytes)
        .expect("decode CompactCbor with presence")
        .verify_with_registry(&registry)
        .expect("verify CompactCbor with presence");
    assert_eq!(expanded_compact_wp, valid_bundle);

    // Helper running a real CapabilityBundle through verify_to_symbolic_with_presence -> sim-core ->
    // Cedar 4.15.0 WITHOUT skipping digest verification or re-signing tampered payloads.
    let assert_bridge_parity_full =
        |label: &str,
         bundle: &CapabilityBundle,
         state: &NodeState,
         eval_now: u64,
         tier: Tier,
         intent_root_epoch: u64,
         manifest_epoch: u64,
         expected_decision: DecisionKind,
         expected_reason: Option<DenyReason>| {
            let (sym_chain, sym_witnesses, sym_presence, oracle) =
                bundle.verify_to_symbolic_with_presence(&registry);
            let req = IntentRequest {
                request_id: 9001,
                invoker: 3,
                tier,
                required_scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0x03,
                }],
                now: eval_now,
                chain: sym_chain,
                witnesses: sym_witnesses,
                causal_anchor: bundle.history_merkle_root.map(Hash::from),
                intent_challenge_hash: Hash::from(intent_challenge_cid),
                presence: sym_presence,
                policy_forbid_flag: false,
                intent_root_epoch,
                manifest_epoch,
            };

            let core_receipt = evaluate_intent(&oracle, state, &req);
            let cedar_receipt = engine
                .evaluate_intent(&oracle, state, &req, 0x03)
                .expect("Cedar evaluation must succeed")
                .receipt;

            assert_eq!(
                core_receipt.decision, expected_decision,
                "[{label}] sim-core decision mismatch"
            );
            assert_eq!(
                core_receipt.deny_reason, expected_reason,
                "[{label}] sim-core deny_reason mismatch"
            );
            assert_eq!(
                cedar_receipt.decision, expected_decision,
                "[{label}] Cedar decision mismatch"
            );
            assert_eq!(
                cedar_receipt.deny_reason, expected_reason,
                "[{label}] Cedar deny_reason mismatch"
            );
            assert_eq!(
                core_receipt, cedar_receipt,
                "[{label}] PolicyReceipt parity mismatch between sim-core and Cedar 4.15.0"
            );
        };

    let assert_bridge_parity =
        |label: &str,
         bundle: &CapabilityBundle,
         state: &NodeState,
         eval_now: u64,
         expected_decision: DecisionKind,
         expected_reason: Option<DenyReason>| {
            assert_bridge_parity_full(
                label,
                bundle,
                state,
                eval_now,
                Tier::High,
                0,
                0,
                expected_decision,
                expected_reason,
            );
        };

    // Case 1: Valid Ed25519 + BLAKE3 depth-2 bundle + 2-of-2 proximity witnesses -> Permit
    assert_bridge_parity(
        "valid-ed25519-blake3-bundle",
        &decoded_full,
        &base_state,
        now,
        DecisionKind::Permit,
        None,
    );

    // Case 2: Tampered Ed25519 signature on leaf delegation (1 bit flipped, NOT re-signed)
    let mut tampered_del_sig = valid_bundle.clone();
    tampered_del_sig.chain[1].signature[17] ^= 0x04;
    assert!(tampered_del_sig.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-delegation-ed25519-sig",
        &tampered_del_sig,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidSignature),
    );

    // Case 3: Tampered Ed25519 signature on witness receipt (1 bit flipped, NOT re-signed)
    let mut tampered_wit_sig = valid_bundle.clone();
    tampered_wit_sig.witnesses[0].signature[3] ^= 0x80;
    assert!(tampered_wit_sig.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-witness-ed25519-sig",
        &tampered_wit_sig,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidSignature),
    );

    // Case 4: Tampered delegation payload (mutated expiry WITHOUT recomputing BLAKE3 CID or signature)
    let mut tampered_payload = valid_bundle.clone();
    tampered_payload.chain[1].body.expiry += 10_000;
    assert!(tampered_payload.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-delegation-payload-blake3-cid",
        &tampered_payload,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidSignature),
    );

    // Case 5: Tampered BLAKE3 CID byte (1 bit flipped in delegation CID)
    let mut tampered_cid = valid_bundle.clone();
    tampered_cid.chain[0].cid.0[0] ^= 0x01;
    // Also update child parent_cid to isolate CID verification rather than structural link check
    tampered_cid.chain[1].body.parent_cid = Some(tampered_cid.chain[0].cid);
    assert!(tampered_cid.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-delegation-blake3-cid-bit",
        &tampered_cid,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidSignature),
    );

    // Case 6: Tampered witness payload (forged closer distance_cm without valid witness signature)
    let mut tampered_wit_payload = valid_bundle.clone();
    tampered_wit_payload.witnesses[1].body.distance_cm = 10;
    assert!(tampered_wit_payload.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-witness-payload-blake3-cid",
        &tampered_wit_payload,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidSignature),
    );

    // Case 7: Revoked BLAKE3 CID in local CRDT state
    let mut revoked_state = base_state.clone();
    revoked_state.revoked_cids.push(Hash::from(d1.cid));
    assert_bridge_parity(
        "revoked-blake3-cid",
        &valid_bundle,
        &revoked_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::RevokedCid),
    );

    // Case 8: Expired delegation (real signed bundle evaluated after leaf expiry)
    assert_bridge_parity(
        "expired-delegation",
        &valid_bundle,
        &base_state,
        now + 550,
        DecisionKind::Deny,
        Some(DenyReason::ExpiredDelegation),
    );

    // Case 9: Insufficient witness quorum (only 1 valid signed witness when quorum_k = 2)
    let single_wit_bundle = CapabilityBundle {
        chain: vec![d1, d2],
        witnesses: vec![w1],
        history_merkle_root: Some(epoch_cid),
        presence: Some(valid_presence),
    };
    assert_bridge_parity(
        "insufficient-witness-quorum",
        &single_wit_bundle,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InsufficientWitnessQuorum),
    );

    // Case 10: Missing user-presence attestation on Tier::High -> MissingUserPresence
    assert_bridge_parity(
        "missing-user-presence",
        &bundle_without_presence,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::MissingUserPresence),
    );

    // Case 11: Stale real Ed25519-signed user-presence attestation -> StaleUserPresence
    let stale_presence = SignedUserPresenceAttestation::sign(
        &kp_auth,
        UserPresenceBody {
            authenticator: 301,
            subject: 3,
            challenge_cid: intent_challenge_cid,
            attested_at: now - 120,
            user_verified: true,
        },
    )
    .expect("sign stale user presence");
    let stale_presence_bundle = CapabilityBundle {
        presence: Some(stale_presence),
        ..bundle_without_presence.clone()
    };
    assert!(stale_presence_bundle.verify_all(&registry).is_ok());
    assert_bridge_parity(
        "stale-user-presence",
        &stale_presence_bundle,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::StaleUserPresence),
    );

    // Case 12: Tampered Ed25519 signature on user-presence attestation (1 bit flipped, NOT re-signed)
    let mut tampered_presence_sig = valid_bundle.clone();
    tampered_presence_sig
        .presence
        .as_mut()
        .expect("presence")
        .signature[11] ^= 0x20;
    assert!(tampered_presence_sig.verify_all(&registry).is_err());
    assert_bridge_parity(
        "tampered-user-presence-ed25519-sig",
        &tampered_presence_sig,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidUserPresence),
    );

    // Case 13: Real Ed25519-signed presence from an unenrolled authenticator (DID 399 not in trusted_authenticators)
    let unenrolled_presence = SignedUserPresenceAttestation::sign(
        &kp_unenrolled_auth,
        UserPresenceBody {
            authenticator: 399,
            subject: 3,
            challenge_cid: intent_challenge_cid,
            attested_at: now - 1,
            user_verified: true,
        },
    )
    .expect("sign unenrolled user presence");
    let unenrolled_presence_bundle = CapabilityBundle {
        presence: Some(unenrolled_presence),
        ..bundle_without_presence
    };
    assert!(unenrolled_presence_bundle.verify_all(&registry).is_ok());
    assert_bridge_parity(
        "unenrolled-authenticator-user-presence",
        &unenrolled_presence_bundle,
        &base_state,
        now,
        DecisionKind::Deny,
        Some(DenyReason::InvalidUserPresence),
    );

    // -----------------------------------------------------------------------
    // Cases 14-18: Real Ed25519 + BLAKE3 Owner-Root Epoch & Recovery Flows
    // -----------------------------------------------------------------------
    let kp_root_succ1 = DaemonKeypair::from_u64_seed(10, seed);
    let kp_root_succ2 = DaemonKeypair::from_u64_seed(11, seed);
    let kp_guardian_human = DaemonKeypair::from_u64_seed(401, seed);
    let kp_guardian_device = DaemonKeypair::from_u64_seed(402, seed);
    let mut root_registry = registry.clone();
    root_registry.register_keypair(&kp_root_succ1);
    root_registry.register_keypair(&kp_root_succ2);
    root_registry.register_keypair(&kp_guardian_human);
    root_registry.register_keypair(&kp_guardian_device);

    let commit_e1 = compute_successor_commitment(&kp_root_succ1.public_key_bytes());
    let commit_e2 = compute_successor_commitment(&kp_root_succ2.public_key_bytes());
    assert!(verify_successor_commitment(
        &kp_root_succ1.public_key_bytes(),
        &commit_e1
    ));
    assert!(!verify_successor_commitment(
        &kp_root_succ2.public_key_bytes(),
        &commit_e1
    ));

    let guardians = vec![
        GuardianEntry {
            did: 401,
            gclass: GuardianClass::Human,
        },
        GuardianEntry {
            did: 402,
            gclass: GuardianClass::Device,
        },
    ];

    let signed_m0 = SignedRootManifest::sign(
        &kp_root,
        RootManifestBody {
            epoch: 0,
            root_did: 1,
            prev_manifest_cid: None,
            successor_commitment: commit_e1,
            guardians: guardians.clone(),
            guardian_threshold: 2,
            carried_devices: vec![2, 3],
            recovery_delay_epochs: 72,
            veto_cooldown_epochs: 24,
        },
    )
    .expect("sign genesis root manifest");
    let m0_cbor = signed_m0.encode_dag_cbor().expect("encode m0 DAG-CBOR");
    let decoded_m0 = SignedRootManifest::decode_dag_cbor(&m0_cbor).expect("decode m0 DAG-CBOR");
    decoded_m0
        .verify_with_registry(&root_registry)
        .expect("verify genesis root manifest Ed25519 + BLAKE3");

    let signed_m1 = SignedRootManifest::sign(
        &kp_root_succ1,
        RootManifestBody {
            epoch: 1,
            root_did: 10,
            prev_manifest_cid: Some(signed_m0.cid),
            successor_commitment: commit_e2,
            guardians: guardians.clone(),
            guardian_threshold: 2,
            carried_devices: vec![2, 3],
            recovery_delay_epochs: 72,
            veto_cooldown_epochs: 24,
        },
    )
    .expect("sign epoch-1 root manifest");
    let m1_cbor = signed_m1.encode_dag_cbor().expect("encode m1 DAG-CBOR");
    let decoded_m1 = SignedRootManifest::decode_dag_cbor(&m1_cbor).expect("decode m1 DAG-CBOR");
    decoded_m1
        .verify_with_registry(&root_registry)
        .expect("verify epoch-1 root manifest Ed25519 + BLAKE3");

    // Conflicting equal-epoch manifest at epoch 1 (different carried_devices -> distinct BLAKE3 CID).
    let signed_m1_conflict = SignedRootManifest::sign(
        &kp_root_succ1,
        RootManifestBody {
            epoch: 1,
            root_did: 10,
            prev_manifest_cid: Some(signed_m0.cid),
            successor_commitment: commit_e2,
            guardians,
            guardian_threshold: 2,
            carried_devices: vec![2],
            recovery_delay_epochs: 72,
            veto_cooldown_epochs: 24,
        },
    )
    .expect("sign conflicting epoch-1 root manifest");
    signed_m1_conflict
        .verify_with_registry(&root_registry)
        .expect("verify conflicting epoch-1 manifest");
    assert_ne!(signed_m1.cid, signed_m1_conflict.cid);

    // Also verify real Ed25519 + BLAKE3 SignedGuardianApproval and SignedRecoveryVeto round-trips.
    let signed_approval_h = SignedGuardianApproval::sign(
        &kp_guardian_human,
        GuardianApprovalBody {
            guardian: 401,
            target_epoch: 1,
            target_manifest_cid: signed_m1.cid,
        },
    )
    .expect("sign human guardian approval");
    SignedGuardianApproval::decode_dag_cbor(
        &signed_approval_h
            .encode_dag_cbor()
            .expect("encode approval"),
    )
    .expect("decode approval")
    .verify_with_registry(&root_registry)
    .expect("verify human guardian approval");

    let signed_veto = SignedRecoveryVeto::sign(
        &kp_root_succ1,
        RecoveryVetoBody {
            root_did: 10,
            epoch: 1,
            target_manifest_cid: signed_m1_conflict.cid,
            veto_checkpoint_epoch: 45,
        },
    )
    .expect("sign recovery veto");
    SignedRecoveryVeto::decode_dag_cbor(&signed_veto.encode_dag_cbor().expect("encode veto"))
        .expect("decode veto")
        .verify_with_registry(&root_registry)
        .expect("verify recovery veto");

    let sym_m0 = decoded_m0.to_symbolic();
    let sym_m1 = decoded_m1.to_symbolic();
    let sym_m1_conflict = signed_m1_conflict.to_symbolic();
    let sym_veto = signed_veto.to_symbolic();
    let root_oracle = ListOracle::new(vec![
        OracleEntry {
            signer: sym_m0.root_did,
            payload_hash: sym_m0.sig.payload_hash,
        },
        OracleEntry {
            signer: sym_m1.root_did,
            payload_hash: sym_m1.sig.payload_hash,
        },
        OracleEntry {
            signer: sym_m1_conflict.root_did,
            payload_hash: sym_m1_conflict.sig.payload_hash,
        },
        OracleEntry {
            signer: sym_veto.root_did,
            payload_hash: sym_veto.sig.payload_hash,
        },
    ]);

    let (st_after_m0, ev0) = ingest_root_manifest(&root_oracle, &base_state, &sym_m0);
    assert!(ev0.is_none());
    let (epoch1_state, ev1) = ingest_root_manifest(&root_oracle, &st_after_m0, &sym_m1);
    assert!(ev1.is_none());
    assert_eq!(epoch1_state.active_root_epoch, 1);

    let (equivocated_state, eq_ev) =
        ingest_root_manifest(&root_oracle, &epoch1_state, &sym_m1_conflict);
    assert!(eq_ev.is_some());
    assert!(equivocated_state.root_equivocated);

    // Case 14: Root epoch rollback (manifest_epoch 0 < active_root_epoch 1) -> RootEpochRollback
    assert_bridge_parity_full(
        "root-epoch-rollback",
        &valid_bundle,
        &epoch1_state,
        now,
        Tier::High,
        0,
        0,
        DecisionKind::Deny,
        Some(DenyReason::RootEpochRollback),
    );

    // Case 15: Root equivocation freeze (conflicting signed epoch-1 manifests) -> RootEquivocation
    assert_bridge_parity_full(
        "root-equivocation-freeze",
        &valid_bundle,
        &equivocated_state,
        now,
        Tier::High,
        1,
        1,
        DecisionKind::Deny,
        Some(DenyReason::RootEquivocation),
    );

    // Case 16: Pending guardian recovery challenge window (elapsed 35 < 72) -> RecoveryPending
    let mut pending_state = epoch1_state.clone();
    pending_state.recovery_pending = true;
    pending_state.recovery_start_epoch = 10;
    pending_state.current_checkpoint_epoch = 45;
    assert_bridge_parity_full(
        "recovery-pending-high-tier",
        &valid_bundle,
        &pending_state,
        now,
        Tier::High,
        1,
        1,
        DecisionKind::Deny,
        Some(DenyReason::RecoveryPending),
    );
    // Verify real Ed25519-signed recovery veto cancels pending_state and emits RootFaultEvidence.
    let (vetoed_state, veto_ev) = apply_recovery_veto(&root_oracle, &pending_state, 10, &sym_veto);
    assert!(veto_ev.is_some());
    assert!(!vetoed_state.recovery_pending);
    assert_eq!(vetoed_state.last_veto_epoch, Some(45));

    // Case 17: Old-root Tier::High denied after epoch-1 rotation -> StaleRootManifest
    assert_bridge_parity_full(
        "old-root-high-tier-denied",
        &valid_bundle,
        &epoch1_state,
        now,
        Tier::High,
        0,
        1,
        DecisionKind::Deny,
        Some(DenyReason::StaleRootManifest),
    );

    // Case 18: Old-root Tier::Low grandfathered carry-forward after epoch-1 rotation -> Permit
    assert_bridge_parity_full(
        "old-root-low-tier-grandfathered",
        &valid_bundle,
        &epoch1_state,
        now,
        Tier::Low,
        0,
        1,
        DecisionKind::Permit,
        None,
    );

    println!(
        "Gate 5a Crypto Bridge PASS: 18/18 real Ed25519 + BLAKE3 + CompactCborBundle ({} B no-presence / {} B with-presence) + Owner-Root flows achieved 100% Decision & DenyReason parity across sim-core and cedar-policy 4.15.0",
        compact_bytes.len(),
        compact_with_presence_bytes.len()
    );
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct V006ProtocolVectorSuite {
    schema_version: String,
    lean_toolchain: String,
    vector_count: usize,
    envelope_vectors: Vec<EnvelopeVector>,
    auth_session_vectors: Vec<AuthSessionVector>,
    witness_session_vectors: Vec<WitnessSessionVector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvelopeVector {
    id: String,
    description: String,
    plaintext: Vec<u8>,
    seal_epoch: u64,
    open_epoch: u64,
    corrupt_pad_index: Option<usize>,
    expected_wire_len: usize,
    expected_open_ok: bool,
    expected_plaintext: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProvidedBlobJson {
    claimed_cid: u64,
    actual_digest: u64,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum AuthEventJson {
    #[serde(rename = "RecvWarm")]
    Warm {
        #[serde(rename = "requiredCids")]
        required_cids: Vec<u64>,
        #[serde(rename = "admitPermits")]
        admit_permits: bool,
    },
    #[serde(rename = "RecvCold")]
    Cold {
        #[serde(rename = "requiredCids")]
        required_cids: Vec<u64>,
        #[serde(rename = "admitPermits")]
        admit_permits: bool,
    },
    #[serde(rename = "RecvHydrate")]
    Hydrate {
        #[serde(rename = "providedBlobs")]
        provided_blobs: Vec<ProvidedBlobJson>,
    },
    #[serde(rename = "RecvUnexpected")]
    Unexpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthSessionVector {
    id: String,
    description: String,
    initial_cache_cids: Vec<u64>,
    events: Vec<AuthEventJson>,
    expected_final_state: String,
    expected_cache_cids: Vec<u64>,
    expected_cache_mutated: bool,
    expected_permit: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum WitnessEventJson {
    RecvChallenge {
        #[serde(rename = "channelBindingOk")]
        channel_binding_ok: bool,
        #[serde(rename = "subjectValid")]
        subject_valid: bool,
    },
    IssueEcho {
        #[serde(rename = "echoCounter")]
        echo_counter: u64,
        #[serde(rename = "echoNonce")]
        echo_nonce: u64,
        t0: u64,
    },
    RecvEchoResponse {
        #[serde(rename = "respNonce")]
        resp_nonce: u64,
        t1: u64,
    },
    RecvUnexpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WitnessSessionVector {
    id: String,
    description: String,
    max_bound_rtt_ns: u64,
    events: Vec<WitnessEventJson>,
    expected_final_state: String,
    expected_receipt_count: u8,
    expected_outcome: String,
}

fn resolve_v006_protocol_vectors_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../vectors/v006_protocol_vectors.json"),
        PathBuf::from("../vectors/v006_protocol_vectors.json"),
        PathBuf::from("vectors/v006_protocol_vectors.json"),
    ];
    for p in &candidates {
        if p.exists() {
            return p.clone();
        }
    }
    candidates[0].clone()
}

/// Exact mirror of `DaemonSpec.ExportProtocolVectors.refKey`.
const LEAN_REF_KEY: u64 = 77;

/// Exact mirror of `DaemonSpec.ExportProtocolVectors.refNonce`.
fn lean_ref_nonce() -> [u8; BLINDED_GOSSIP_NONCE_BYTES] {
    let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
    for (i, slot) in nonce.iter_mut().enumerate() {
        *slot = ((i * 11 + 3) % 256) as u8;
    }
    nonce
}

/// Exact byte-for-byte mirror of `DaemonSpec.refStreamFn` (`EnvelopeSpec.lean` lines 124-126).
fn lean_ref_stream_fn(
    version: u8,
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] {
    let key = u128::from(LEAN_REF_KEY);
    let ver = u128::from(version);
    let mut nonce_mix = key * 131 + ver * 17 + 1;
    for &b in nonce {
        nonce_mix = (nonce_mix * 31 + u128::from(b) + 17) % 65_521;
    }
    let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = i as u128;
        *slot = ((nonce_mix + idx * 37 + key * 13 + ver * 7) % 256) as u8;
    }
    out
}

/// Exact byte-for-byte mirror of `DaemonSpec.refMacFn` (`EnvelopeSpec.lean` lines 128-132).
fn lean_ref_mac_fn(
    version: u8,
    nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
    aad: &[u8; 8],
    ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
    let key = u128::from(LEAN_REF_KEY);
    let sealed_root_epoch = u128::from(u64::from_le_bytes(*aad));
    let ver = u128::from(version);
    let h0 = (key * 131 + sealed_root_epoch * 257 + ver * 17 + 3) % 65_521;
    let mut h1 = h0;
    for &b in nonce {
        h1 = (h1 * 31 + u128::from(b) + 1) % 65_521;
    }
    let mut h2 = h1;
    for &b in ciphertext {
        h2 = (h2 * 37 + u128::from(b) + 5) % 65_521;
    }
    let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
    for (i, slot) in tag.iter_mut().enumerate() {
        let idx = i as u128;
        *slot = ((h2 + sealed_root_epoch * (idx + 1) + key * (idx + 3) + idx * 29) % 256) as u8;
    }
    tag
}

fn auth_state_canonical<C>(state: &AuthSessionState<C>) -> &'static str {
    match state {
        AuthSessionState::Idle => "Idle",
        AuthSessionState::AwaitingHydration { .. } => "AwaitingHydration",
        AuthSessionState::Terminated { permit: true } => "TerminatedPermit",
        AuthSessionState::Terminated { permit: false } => "TerminatedDeny",
    }
}

fn witness_state_canonical(state: WitnessSessionState) -> &'static str {
    match state {
        WitnessSessionState::Idle => "Idle",
        WitnessSessionState::ChallengeVerified => "ChallengeVerified",
        WitnessSessionState::EchoIssued { .. } => "EchoIssued",
        WitnessSessionState::Terminated(_) => "Terminated",
    }
}

fn witness_outcome_canonical(outcome: WitnessOutcome) -> &'static str {
    match outcome {
        WitnessOutcome::None => "None",
        WitnessOutcome::Receipt => "Receipt",
        WitnessOutcome::RejectedChannelBinding => "RejectedChannelBinding",
        WitnessOutcome::RejectedPolicy => "RejectedPolicy",
        WitnessOutcome::BoundTimeout => "BoundTimeout",
        WitnessOutcome::MalformedProtocol => "MalformedProtocol",
    }
}

#[test]
fn gate_5a_v006_envelope_and_session_automata_differential_parity() {
    let vectors_path = resolve_v006_protocol_vectors_path();
    let raw_json = fs::read_to_string(&vectors_path).unwrap_or_else(|err| {
        panic!(
            "Gate 5a failed to read v0.0.6 protocol vectors from `{}`: {err}",
            vectors_path.display()
        )
    });
    let suite: V006ProtocolVectorSuite = serde_json::from_str(&raw_json).unwrap_or_else(|err| {
        panic!(
            "Gate 5a failed to parse v0.0.6 protocol vectors from `{}`: {err}",
            vectors_path.display()
        )
    });

    assert_eq!(
        suite.schema_version, "1.0.0",
        "unexpected v0.0.6 protocol vector schemaVersion"
    );
    assert_eq!(
        suite.lean_toolchain, "leanprover/lean4:v4.36.0",
        "unexpected v0.0.6 protocol vector leanToolchain"
    );
    let computed_count = suite.envelope_vectors.len()
        + suite.auth_session_vectors.len()
        + suite.witness_session_vectors.len();
    assert_eq!(
        suite.vector_count, computed_count,
        "vectorCount header must match sum of envelope + authSession + witnessSession vectors"
    );
    assert!(
        suite.vector_count >= 28,
        "expected >= 28 v0.0.6 protocol vectors, got {}",
        suite.vector_count
    );

    // 1. Blinded Gossip Envelope Vectors (256 B fixed-size, epoch-AAD binding, zero-padding)
    let nonce = lean_ref_nonce();
    for v in &suite.envelope_vectors {
        assert!(
            !v.description.is_empty(),
            "[{}] envelope vector description must be non-empty",
            v.id
        );
        let env = seal_with_primitives(
            nonce,
            v.seal_epoch,
            &v.plaintext,
            lean_ref_stream_fn,
            lean_ref_mac_fn,
        )
        .unwrap_or_else(|err| {
            panic!(
                "[{}] ({}) seal_with_primitives failed: {err}",
                v.id, v.description
            )
        });

        let env_to_open = if let Some(pad_idx) = v.corrupt_pad_index {
            let stream = lean_ref_stream_fn(env.version, &env.nonce);
            let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
            for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
                padded[i] = env.ciphertext[i] ^ stream[i];
            }
            padded[pad_idx] = 0xFF;
            seal_padded_with_primitives(
                env.nonce,
                v.seal_epoch,
                &padded,
                lean_ref_stream_fn,
                lean_ref_mac_fn,
            )
        } else {
            env
        };

        let wire = env_to_open.to_bytes();
        assert_eq!(
            wire.len(),
            BLINDED_GOSSIP_WIRE_BYTES,
            "[{}] envelope wire length must equal 256 B",
            v.id
        );
        assert_eq!(
            wire.len(),
            v.expected_wire_len,
            "[{}] ({}) wire length mismatch",
            v.id,
            v.description
        );

        let open_res =
            open_with_primitives(&wire, v.open_epoch, lean_ref_stream_fn, lean_ref_mac_fn).ok();
        assert_eq!(
            open_res.is_some(),
            v.expected_open_ok,
            "[{}] ({}) open_res.is_some() parity mismatch",
            v.id,
            v.description
        );
        assert_eq!(
            open_res, v.expected_plaintext,
            "[{}] ({}) opened plaintext parity mismatch",
            v.id, v.description
        );
    }

    // 2. DAEMON_AUTH_ALPN Session Automaton Vectors
    for v in &suite.auth_session_vectors {
        assert!(
            !v.description.is_empty(),
            "[{}] auth session vector description must be non-empty",
            v.id
        );
        let mut machine: AuthSessionMachine<u64> =
            AuthSessionMachine::new(v.initial_cache_cids.iter().copied());

        for ev in &v.events {
            let mapped = match ev {
                AuthEventJson::Warm {
                    required_cids,
                    admit_permits,
                } => AuthSessionEvent::RecvWarm {
                    required_cids: required_cids.clone(),
                    admit_permits: *admit_permits,
                },
                AuthEventJson::Cold {
                    required_cids,
                    admit_permits,
                } => AuthSessionEvent::RecvCold {
                    required_cids: required_cids.clone(),
                    admit_permits: *admit_permits,
                },
                AuthEventJson::Hydrate { provided_blobs } => AuthSessionEvent::RecvHydrate {
                    provided_blobs: provided_blobs
                        .iter()
                        .map(|b| (b.claimed_cid, b.actual_digest))
                        .collect(),
                },
                AuthEventJson::Unexpected => AuthSessionEvent::RecvUnexpected,
            };
            let _ = machine.step(mapped);
        }

        assert_eq!(
            auth_state_canonical(machine.state()),
            v.expected_final_state,
            "[{}] ({}) auth final state mismatch",
            v.id,
            v.description
        );
        assert_eq!(
            machine.cache(),
            v.expected_cache_cids.as_slice(),
            "[{}] ({}) auth cache CID list mismatch",
            v.id,
            v.description
        );
        assert_eq!(
            machine.cache_mutated(),
            v.expected_cache_mutated,
            "[{}] ({}) auth cache_mutated flag mismatch",
            v.id,
            v.description
        );
        assert_eq!(
            machine.is_permitted(),
            v.expected_permit,
            "[{}] ({}) auth permit outcome mismatch",
            v.id,
            v.description
        );
    }

    // 3. DAEMON_WITNESS_ALPN Session Automaton Vectors
    for v in &suite.witness_session_vectors {
        assert!(
            !v.description.is_empty(),
            "[{}] witness session vector description must be non-empty",
            v.id
        );
        let mut machine = WitnessSessionMachine::new(v.max_bound_rtt_ns);

        for ev in &v.events {
            let mapped = match ev {
                WitnessEventJson::RecvChallenge {
                    channel_binding_ok,
                    subject_valid,
                } => WitnessSessionEvent::RecvChallenge {
                    channel_binding_ok: *channel_binding_ok,
                    subject_valid: *subject_valid,
                },
                WitnessEventJson::IssueEcho {
                    echo_counter,
                    echo_nonce,
                    t0,
                } => WitnessSessionEvent::IssueEcho {
                    echo_counter: *echo_counter,
                    echo_nonce: *echo_nonce,
                    t0: *t0,
                },
                WitnessEventJson::RecvEchoResponse { resp_nonce, t1 } => {
                    WitnessSessionEvent::RecvEchoResponse {
                        resp_nonce: *resp_nonce,
                        t1: *t1,
                    }
                }
                WitnessEventJson::RecvUnexpected => WitnessSessionEvent::RecvUnexpected,
            };
            let _ = machine.step(mapped);
            assert!(
                machine.receipt_count() <= 1,
                "[{}] witness receipt_count invariant violated: {}",
                v.id,
                machine.receipt_count()
            );
        }

        assert_eq!(
            witness_state_canonical(machine.state()),
            v.expected_final_state,
            "[{}] ({}) witness final state mismatch",
            v.id,
            v.description
        );
        assert!(
            machine.receipt_count() <= 1,
            "[{}] witness receipt_count exceeded 1: {}",
            v.id,
            machine.receipt_count()
        );
        assert_eq!(
            machine.receipt_count(),
            v.expected_receipt_count,
            "[{}] ({}) witness receipt_count mismatch",
            v.id,
            v.description
        );
        assert_eq!(
            witness_outcome_canonical(machine.outcome()),
            v.expected_outcome,
            "[{}] ({}) witness outcome mismatch",
            v.id,
            v.description
        );
    }

    println!(
        "Gate 5a v0.0.6 Protocol Parity PASS: verified {}/{} Lean 4.36 protocol vectors (envelope={}, auth_session={}, witness_session={}) with 100% parity against mesh-codec",
        computed_count,
        suite.vector_count,
        suite.envelope_vectors.len(),
        suite.auth_session_vectors.len(),
        suite.witness_session_vectors.len(),
    );
}
