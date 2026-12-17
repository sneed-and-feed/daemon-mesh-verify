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

use std::path::PathBuf;

use sim_core::{
    CapabilityBundle, CompactCborBundle, DOMAIN_EPOCH, DOMAIN_USER_PRESENCE, DaemonKeypair,
    DecisionKind, DelegationBody, DenyReason, EpochHeader, GuardianApprovalBody, GuardianClass,
    GuardianEntry, IntentRequest, KeyRegistry, ListOracle, NodeState, OracleEntry,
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
    let anchor_hash = epoch_cid.to_hash53();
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
            payload_hash: 0,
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
        active_manifest_hash: 0,
        active_successor_commitment: 1,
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
        witnesses: vec![w1, w2],
        history_merkle_root: Some(epoch_cid),
        presence: None,
    };

    let valid_bundle = CapabilityBundle {
        presence: Some(valid_presence),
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
                causal_anchor: bundle.history_merkle_root.map(|c| c.to_hash53()),
                intent_challenge_hash: intent_challenge_cid.to_hash53(),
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
    revoked_state.revoked_cids.push(d1.cid.to_hash53());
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
