//! `sim-core` — 1:1 Rust mirror of Lean 4 `DaemonSpec`, real Ed25519/BLAKE3/DAG-CBOR
//! wire cryptography, typed A2A v1.0 framing, and golden vector deserialization.

#![forbid(unsafe_code)]

pub mod a2a;
pub mod cbor;
pub mod crypto;
pub mod dolev_yao;
pub mod kernel;
pub mod sig_alg;
pub mod signer;
pub mod types;

pub use a2a::{
    A2A_PROTOCOL_VERSION, A2aError, AgentCard, JSONRPC_VERSION, JsonRpcIntentFrame,
    MethodCapability, NumericBound, ParamSchema,
};
pub use cbor::{WireError, from_dag_cbor, to_dag_cbor};
pub use crypto::{
    CapabilityBundle, Cid, CompactCborBundle, CompactCborDelegation, CompactCborWitness,
    CryptoError, DOMAIN_AGENT_CARD, DOMAIN_DELEGATION, DOMAIN_EPOCH, DOMAIN_GUARDIAN_APPROVAL,
    DOMAIN_RECOVERY_VETO, DOMAIN_REVOCATION, DOMAIN_ROOT_MANIFEST, DOMAIN_ROOT_SUCCESSOR,
    DOMAIN_ROOT_TRANSITION, DOMAIN_USER_PRESENCE, DOMAIN_WITNESS, DOMAIN_WITNESS_SET,
    DaemonKeypair, DelegationBody, EpochHeaderBody, GuardianApprovalBody, KeyRegistry,
    RecoveryVetoBody, RevocationBody, RootManifestBody, SignedDelegation, SignedEpochHeader,
    SignedGuardianApproval, SignedRecoveryVeto, SignedRevocation, SignedRootManifest,
    SignedUserPresenceAttestation, SignedWitnessReceipt, UserPresenceBody, WitnessReceiptBody,
    blake3_cid, compute_successor_commitment, ct_eq_bytes, decode_hex, decode_hex_32, encode_hex,
    verify_cid, verify_ed25519, verify_successor_commitment, verifying_key_from_hex,
};
pub use dolev_yao::{
    ListOracle, SignedPayload, VerifyOracle, delegation_payload_hash, epoch_payload_hash,
    guardian_approval_payload_hash, hash256_from_words, key_rotation_payload_hash, payload_hash,
    presence_payload_hash, recovery_veto_payload_hash, revocation_payload_hash,
    root_manifest_payload_hash, root_transition_payload_hash, successor_commitment_hash,
    verify_sig, witness_payload_hash,
};
pub use kernel::{
    admit, advance_clock, apply_recovery_veto, causal_anchor_resolved,
    chain_structural_sigs_and_scope_valid, detect_equivocation, detect_root_equivocation,
    epoch_sig_valid, evaluate_intent, guardian_approval_sig_valid, has_known_epoch,
    has_mixed_guardian_classes, ingest_epoch, ingest_root_manifest, is_qualified_guardian_approval,
    is_qualified_witness, list_set_eq, merge_equivocators, merge_revocations, merge_state,
    presence_fresh, presence_key_enrolled, presence_sig_valid, qualified_recovery_guardian_dids,
    qualified_witness_dids, recovery_veto_sig_valid, recovery_window_active,
    root_manifest_sig_valid, security_sets_eq, valid_chain, valid_epoch_checkpoint,
    valid_genesis_manifest, valid_root_transition, validate_chain, validate_presence,
    validate_root_state, validate_witnesses, witness_fresh, witness_in_range, witness_sig_valid,
};
pub use sig_alg::{
    AgileKeypair, ED25519_PK_BYTES, ED25519_SIG_BYTES, HYBRID_PK_BYTES, HYBRID_SIG_BYTES,
    ML_DSA_44_PK_BYTES, ML_DSA_44_SIG_BYTES, PublicKeyMaterial, SigAlg, SignatureMaterial,
    compute_successor_commitment_agile, verify_agile, verify_agile_raw,
    verify_successor_commitment_agile,
};
pub use signer::{
    DOMAIN_HARDWARE_KEY, DOMAIN_HARDWARE_QUOTE, EnclaveKind, HardwareAttestation,
    MockHardwareEnclaveSigner, SignerBackend, SoftwareSigner, compute_hardware_key_cid,
    verify_hardware_attestation,
};
pub use types::{
    Action, DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS, Decision, DecisionKind,
    Delegation, DenyReason, Did, DistanceCm, EXPECTED_LEAN_TOOLCHAIN, EpochHeader, FaultEvidence,
    GoldenVector, GoldenVectorSuite, GuardianApproval, GuardianClass, GuardianEntry, Hash,
    IntentRequest, NodeState, OracleEntry, PolicyReceipt, RecoveryVeto, ResourceMask,
    RootFaultEvidence, RootManifest, RootState, RootTransition, Scope, ScopeEntry, SeqNo, Sig,
    Tier, Timestamp, UserPresenceAttestation, VECTOR_SCHEMA_VERSION, VectorError, WitnessReceipt,
    scope_entry_sub, scope_sub,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn miri_deterministic_kernel_chain_quorum_and_equivocation() {
        let mut oracle = ListOracle::default();

        let mut genesis = EpochHeader {
            author: 1,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: 90,
            root_hash: Hash::from_u64(500),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        genesis.sig.payload_hash = epoch_payload_hash(&genesis);
        oracle.insert(1, genesis.sig.payload_hash);

        let mut del = Delegation {
            cid: Hash::from_u64(77),
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0x0F,
            }],
            not_before: 50,
            expiry: 200,
            parent_cid: None,
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        del.sig.payload_hash = delegation_payload_hash(&del);
        oracle.insert(1, del.sig.payload_hash);

        let mut w1 = WitnessReceipt {
            witness: 10,
            subject: 2,
            epoch_hash: Hash::from_u64(500),
            distance_cm: 120,
            timestamp: 99,
            sig: Sig {
                signer: 10,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        w1.sig.payload_hash = witness_payload_hash(&w1);
        oracle.insert(10, w1.sig.payload_hash);

        let mut w2 = WitnessReceipt {
            witness: 11,
            subject: 2,
            epoch_hash: Hash::from_u64(500),
            distance_cm: 140,
            timestamp: 100,
            sig: Sig {
                signer: 11,
                payload_hash: Hash::ZERO,
                tag: 2,
            },
        };
        w2.sig.payload_hash = witness_payload_hash(&w2);
        oracle.insert(11, w2.sig.payload_hash);

        let mut att = UserPresenceAttestation {
            authenticator: 301,
            subject: 2,
            challenge_hash: Hash::from_u64(7777),
            attested_at: 98,
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: Hash::ZERO,
                tag: 3,
            },
        };
        att.sig.payload_hash = presence_payload_hash(&att);
        oracle.insert(301, att.sig.payload_hash);

        let st = NodeState {
            local_clock: 100,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![10, 11],
            trusted_authenticators: vec![301],
            known_epochs: vec![genesis],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: 1,
            active_manifest_hash: Hash::from_u64(9001),
            active_successor_commitment: successor_commitment_hash(2),
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 100,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![],
        };

        let req = IntentRequest {
            request_id: 1,
            invoker: 2,
            tier: Tier::High,
            required_scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0x03,
            }],
            now: 100,
            chain: vec![del],
            witnesses: vec![w1, w2],
            causal_anchor: Some(Hash::from_u64(500)),
            intent_challenge_hash: Hash::from_u64(7777),
            presence: Some(att),
            policy_forbid_flag: false,
            intent_root_epoch: 1,
            manifest_epoch: 1,
        };
        assert_eq!(admit(&oracle, &st, &req), Decision::Permit);

        // Equivocating epoch triggers deterministic FaultEvidence and denies subsequent intents.
        let mut fork_ep = EpochHeader {
            author: 1,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: 91,
            root_hash: Hash::from_u64(999),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 2,
            },
        };
        fork_ep.sig.payload_hash = epoch_payload_hash(&fork_ep);
        oracle.insert(1, fork_ep.sig.payload_hash);

        let (st_after, evidence) = ingest_epoch(&oracle, &st, &fork_ep);
        assert!(evidence.is_some());
        assert_eq!(
            admit(&oracle, &st_after, &req),
            Decision::Deny(DenyReason::EquivocatingActor)
        );
    }

    #[test]
    fn miri_deterministic_crdt_semilattice_laws() {
        let base = NodeState {
            local_clock: 10,
            revoked_cids: vec![Hash::from_u64(1), Hash::from_u64(2)],
            revoked_dids: vec![10],
            trusted_witnesses: vec![100, 101],
            trusted_authenticators: vec![301],
            known_epochs: vec![],
            equivocators: vec![50],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 10,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![],
        };
        let peer_a = NodeState {
            local_clock: 12,
            revoked_cids: vec![Hash::from_u64(2), Hash::from_u64(3)],
            revoked_dids: vec![11],
            equivocators: vec![51],
            ..base.clone()
        };
        let peer_b = NodeState {
            local_clock: 15,
            revoked_cids: vec![Hash::from_u64(3), Hash::from_u64(4)],
            revoked_dids: vec![10, 12],
            equivocators: vec![50, 52],
            ..base.clone()
        };

        assert!(security_sets_eq(
            &merge_state(&base, &peer_a),
            &merge_state(&peer_a, &base)
        ));
        assert!(security_sets_eq(
            &merge_state(&merge_state(&base, &peer_a), &peer_b),
            &merge_state(&base, &merge_state(&peer_a, &peer_b))
        ));
        assert!(security_sets_eq(&merge_state(&base, &base), &base));
    }

    #[test]
    fn miri_deterministic_crypto_cbor_and_a2a_roundtrip() {
        let kp_root = DaemonKeypair::from_u64_seed(1, 42);
        let kp_wit = DaemonKeypair::from_u64_seed(10, 42);
        let kp_target = DaemonKeypair::from_u64_seed(99, 42);
        let mut registry = KeyRegistry::new();
        registry.register_keypair(&kp_root);
        registry.register_keypair(&kp_wit);
        registry.register_keypair(&kp_target);

        let d1 = SignedDelegation::sign(
            &kp_root,
            DelegationBody {
                issuer: 1,
                audience: 2,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0x07,
                }],
                not_before: 10,
                expiry: 500,
                parent_cid: None,
            },
        )
        .expect("sign delegation");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"miri-epoch-root");
        let w1 = SignedWitnessReceipt::sign(
            &kp_wit,
            WitnessReceiptBody {
                witness: 10,
                subject: 2,
                epoch_cid,
                distance_cm: 95,
                timestamp: 100,
            },
        )
        .expect("sign witness");

        let bundle = CapabilityBundle {
            chain: vec![d1],
            witnesses: vec![w1],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let bytes = bundle.encode_dag_cbor().expect("encode DAG-CBOR");
        let decoded = CapabilityBundle::decode_dag_cbor(&bytes).expect("decode DAG-CBOR");
        assert_eq!(bundle, decoded);
        decoded.verify_all(&registry).expect("verify crypto bundle");

        let card = AgentCard::from_keypair(
            &kp_target,
            vec![MethodCapability {
                method: "daemon.invoke".to_owned(),
                required_tier: Tier::High,
                param_schema_id: "schema.v1".to_owned(),
            }],
        )
        .expect("valid AgentCard");
        let mut bounds = BTreeMap::new();
        bounds.insert(
            "level".to_owned(),
            NumericBound {
                min: 0.0,
                max: 10.0,
            },
        );
        let schema = ParamSchema {
            schema_id: "schema.v1".to_owned(),
            required_keys: vec!["level".to_owned()],
            numeric_bounds: bounds,
            allow_additional_properties: false,
        };
        let frame = JsonRpcIntentFrame {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: 7,
            method: "daemon.invoke".to_owned(),
            params: serde_json::json!({ "level": 5 }),
            capability_chain_cbor: bytes,
            witness_bundle: vec![],
            history_merkle_root: Some(Hash::from(epoch_cid)),
            policy_receipt: None,
        };
        frame
            .validate_against_card(&card, Some(&schema))
            .expect("valid A2A frame");
    }

    #[test]
    fn miri_many_seeds_deterministic_serialization() {
        // Exercises DAG-CBOR, CompactCborBundle, AgentCard, and PolicyReceipt serialization
        // under `-Zmiri-many-seeds=0..16` and asserts exact pinned bytes across all 16 seeds.
        let kp1 = DaemonKeypair::from_u64_seed(1, 2026);
        let kp2 = DaemonKeypair::from_u64_seed(2, 2026);
        let kp_w1 = DaemonKeypair::from_u64_seed(1001, 2026);
        let kp_w2 = DaemonKeypair::from_u64_seed(1002, 2026);
        let mut reg = KeyRegistry::new();
        reg.register_keypair(&kp1);
        reg.register_keypair(&kp2);
        reg.register_keypair(&kp_w1);
        reg.register_keypair(&kp_w2);

        let d1 = SignedDelegation::sign(
            &kp1,
            DelegationBody {
                issuer: 1,
                audience: 2,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0xFF,
                }],
                not_before: 996_400,
                expiry: 1_086_400,
                parent_cid: None,
            },
        )
        .expect("d1");
        let d2 = SignedDelegation::sign(
            &kp2,
            DelegationBody {
                issuer: 2,
                audience: 3,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: 0x7F,
                }],
                not_before: 996_401,
                expiry: 1_086_399,
                parent_cid: Some(d1.cid),
            },
        )
        .expect("d2");
        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"miri-many-seeds-epoch-v1");
        let w1 = SignedWitnessReceipt::sign(
            &kp_w1,
            WitnessReceiptBody {
                witness: 1001,
                subject: 3,
                epoch_cid,
                distance_cm: 110,
                timestamp: 999_998,
            },
        )
        .expect("w1");
        let w2 = SignedWitnessReceipt::sign(
            &kp_w2,
            WitnessReceiptBody {
                witness: 1002,
                subject: 3,
                epoch_cid,
                distance_cm: 125,
                timestamp: 999_998,
            },
        )
        .expect("w2");

        let bundle = CapabilityBundle {
            chain: vec![d1, d2],
            witnesses: vec![w1, w2],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let full_cbor = bundle.encode_dag_cbor().expect("full cbor");
        let compact = CompactCborBundle::from_bundle_with_registry(&bundle, &reg).expect("compact");
        let compact_cbor = compact.encode_compact_cbor().expect("compact cbor");
        assert_eq!(
            compact_cbor.len(),
            452,
            "warm CompactCborBundle without presence must stay exact 452 B: got {} B",
            compact_cbor.len()
        );

        let decoded_compact =
            CompactCborBundle::decode_compact_cbor(&compact_cbor).expect("decode compact");
        let expanded = decoded_compact
            .verify_with_registry(&reg)
            .expect("verify compact");
        assert_eq!(expanded, bundle);

        let receipt = PolicyReceipt {
            request_id: 42,
            decision: DecisionKind::Permit,
            deny_reason: None,
            evaluated_at: 1_000_000,
            verified_witness_count: 2,
            chain_depth: 2,
            causal_anchored: true,
        };
        let receipt_json = serde_json::to_vec(&receipt).expect("receipt json");

        let mut combined =
            Vec::with_capacity(full_cbor.len() + compact_cbor.len() + receipt_json.len());
        combined.extend_from_slice(&full_cbor);
        combined.extend_from_slice(&compact_cbor);
        combined.extend_from_slice(&receipt_json);

        let digest_hex = blake3_cid(b"daemon-mesh/v1/miri-core-determinism", &combined).to_hex();
        // Pinned digest verified identical across all 16 Miri entropy seeds (-Zmiri-many-seeds=0..16),
        // also proving classic Ed25519 DAG-CBOR bytes are 100% unchanged when pq_signature is None.
        assert_eq!(
            digest_hex,
            "559e00e66b74bf8418ba5a3660b52977e32da0f2918fc65d42d415b6b766c4b9",
            "serialization diverged across Miri seeds (compact_len={}, full_len={})",
            compact_cbor.len(),
            full_cbor.len()
        );
        // Also exercise SignedUserPresenceAttestation inside CompactCborBundle under Miri.
        let kp_auth = DaemonKeypair::from_u64_seed(301, 2026);
        reg.register_keypair(&kp_auth);
        let chal_cid = blake3_cid(DOMAIN_USER_PRESENCE, b"miri-intent-challenge-v1");
        let signed_presence = SignedUserPresenceAttestation::sign(
            &kp_auth,
            UserPresenceBody {
                authenticator: 301,
                subject: 3,
                challenge_cid: chal_cid,
                attested_at: 999_999,
                user_verified: true,
            },
        )
        .expect("sign presence");
        let mut bundle_with_presence = bundle;
        bundle_with_presence.presence = Some(signed_presence);
        let compact_with_presence =
            CompactCborBundle::from_bundle_with_registry(&bundle_with_presence, &reg)
                .expect("compact with presence");
        let compact_with_presence_cbor = compact_with_presence
            .encode_compact_cbor()
            .expect("encode compact with presence");
        let decoded_wp = CompactCborBundle::decode_compact_cbor(&compact_with_presence_cbor)
            .expect("decode compact with presence");
        let expanded_wp = decoded_wp
            .verify_with_registry(&reg)
            .expect("verify compact with presence");
        assert_eq!(expanded_wp, bundle_with_presence);
        assert!(
            compact_with_presence_cbor.len() < 600,
            "warm CompactCborBundle with signed user presence exceeded 600 B: {} B",
            compact_with_presence_cbor.len()
        );
    }

    #[test]
    fn miri_deterministic_root_rotation_recovery_veto_and_equivocation() {
        let kp_root0 = DaemonKeypair::from_u64_seed(100, 2026);
        let kp_root1 = DaemonKeypair::from_u64_seed(101, 2026);
        let kp_root2 = DaemonKeypair::from_u64_seed(102, 2026);
        let kp_hum = DaemonKeypair::from_u64_seed(401, 2026);
        let kp_dev = DaemonKeypair::from_u64_seed(402, 2026);
        let mut reg = KeyRegistry::new();
        reg.register_keypair(&kp_root0);
        reg.register_keypair(&kp_root1);
        reg.register_keypair(&kp_root2);
        reg.register_keypair(&kp_hum);
        reg.register_keypair(&kp_dev);

        let comm1 = compute_successor_commitment(&kp_root1.public_key_bytes());
        assert!(verify_successor_commitment(
            &kp_root1.public_key_bytes(),
            &comm1
        ));
        assert!(!verify_successor_commitment(
            &kp_root2.public_key_bytes(),
            &comm1
        ));
        assert!(!verify_successor_commitment(
            &kp_root1.public_key_bytes(),
            &Cid([0u8; 32])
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

        // Empty commitment MUST fail closed.
        let empty_err = SignedRootManifest::sign(
            &kp_root0,
            RootManifestBody {
                epoch: 0,
                root_did: 100,
                prev_manifest_cid: None,
                successor_commitment: Cid([0u8; 32]),
                guardians: guardians.clone(),
                guardian_threshold: 2,
                carried_devices: vec![500],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        );
        assert!(matches!(
            empty_err,
            Err(CryptoError::EmptySuccessorCommitment)
        ));

        let m0 = SignedRootManifest::sign(
            &kp_root0,
            RootManifestBody {
                epoch: 0,
                root_did: 100,
                prev_manifest_cid: None,
                successor_commitment: comm1,
                guardians: guardians.clone(),
                guardian_threshold: 2,
                carried_devices: vec![500],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        )
        .expect("sign genesis manifest");
        let m0_bytes = m0.encode_dag_cbor().expect("encode m0");
        let m0_dec = SignedRootManifest::decode_dag_cbor(&m0_bytes).expect("decode m0");
        assert_eq!(m0_dec, m0);
        m0_dec.verify_with_registry(&reg).expect("verify m0");

        let comm2 = compute_successor_commitment(&kp_root2.public_key_bytes());
        let m1 = SignedRootManifest::sign(
            &kp_root1,
            RootManifestBody {
                epoch: 1,
                root_did: 101,
                prev_manifest_cid: Some(m0.cid),
                successor_commitment: comm2,
                guardians,
                guardian_threshold: 2,
                carried_devices: vec![500],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        )
        .expect("sign epoch-1 manifest");
        m1.verify_with_registry(&reg).expect("verify m1");

        // Symbolic transition & mixed guardian recovery + veto + equivocation checks.
        let mut oracle = ListOracle::default();
        let mut sym_m0 = m0.to_symbolic();
        sym_m0.successor_commitment = successor_commitment_hash(101);
        sym_m0.sig.payload_hash = root_manifest_payload_hash(&sym_m0);
        oracle.insert(sym_m0.root_did, sym_m0.sig.payload_hash);
        assert!(valid_genesis_manifest(&oracle, &sym_m0));

        let sym_m1 = m1.to_symbolic();
        oracle.insert(sym_m1.root_did, sym_m1.sig.payload_hash);

        let a_hum = SignedGuardianApproval::sign(
            &kp_hum,
            GuardianApprovalBody {
                guardian: 401,
                target_epoch: 1,
                target_manifest_cid: m1.cid,
            },
        )
        .expect("sign human approval");
        let a_dev = SignedGuardianApproval::sign(
            &kp_dev,
            GuardianApprovalBody {
                guardian: 402,
                target_epoch: 1,
                target_manifest_cid: m1.cid,
            },
        )
        .expect("sign device approval");
        a_hum.verify_with_registry(&reg).expect("verify hum");
        a_dev.verify_with_registry(&reg).expect("verify dev");
        let sym_ah = a_hum.to_symbolic();
        let sym_ad = a_dev.to_symbolic();
        oracle.insert(sym_ah.guardian, sym_ah.sig.payload_hash);
        oracle.insert(sym_ad.guardian, sym_ad.sig.payload_hash);

        let tr_rec = RootTransition::GuardianRecovery {
            prev_epoch: 0,
            new_manifest: sym_m1.clone(),
            approvals: vec![sym_ah, sym_ad],
            initiated_at_epoch: 100,
            completed_at_epoch: 172,
            vetoed: false,
        };
        assert!(valid_root_transition(
            &oracle,
            successor_commitment_hash,
            &sym_m0,
            None,
            &tr_rec
        ));
        // Cooldown violation after veto at epoch 80 (80 + 24 = 104 > 100) MUST fail.
        assert!(!valid_root_transition(
            &oracle,
            successor_commitment_hash,
            &sym_m0,
            Some(80),
            &tr_rec
        ));

        // Veto cancels pending recovery and sets last_veto_epoch + emits RootFaultEvidence.
        let veto = SignedRecoveryVeto::sign(
            &kp_root0,
            RecoveryVetoBody {
                root_did: 100,
                epoch: 0,
                target_manifest_cid: m1.cid,
                veto_checkpoint_epoch: 110,
            },
        )
        .expect("sign veto");
        veto.verify_with_registry(&reg).expect("verify veto");
        let sym_veto = veto.to_symbolic();
        oracle.insert(sym_veto.root_did, sym_veto.sig.payload_hash);

        let mut st = NodeState {
            local_clock: 100,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![10, 11],
            trusted_authenticators: vec![301],
            known_epochs: vec![],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 10,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: 0,
            active_manifest_hash: sym_m0.manifest_hash,
            active_successor_commitment: sym_m0.successor_commitment,
            root_equivocated: false,
            recovery_pending: true,
            recovery_start_epoch: 100,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 110,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![sym_m0],
        };
        let (st_vetoed, ev_veto) = apply_recovery_veto(&oracle, &st, 100, &sym_veto);
        assert!(ev_veto.is_some());
        assert!(!st_vetoed.recovery_pending);
        assert_eq!(st_vetoed.last_veto_epoch, Some(110));

        // Equal-epoch conflicting root manifest triggers root_equivocated + RootFaultEvidence.
        let mut fork_m0 = st.known_root_manifests[0].clone();
        fork_m0.manifest_hash.0[31] ^= 0x55;
        fork_m0.sig.payload_hash = root_manifest_payload_hash(&fork_m0);
        oracle.insert(fork_m0.root_did, fork_m0.sig.payload_hash);
        let (st_eq, ev_eq) = ingest_root_manifest(&oracle, &st, &fork_m0);
        assert!(ev_eq.is_some());
        assert!(st_eq.root_equivocated);
        st.apply_root_state(st_eq.root_state());
        assert!(st.root_equivocated);
    }

    #[test]
    fn hash256_serde_and_lean_reference_vectors() {
        // Basic Hash helpers & lossless Cid conversion.
        assert!(Hash::ZERO.is_zero());
        assert!(!Hash::ONE.is_zero());
        assert_eq!(
            Hash::ZERO.to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            Hash::from_u64(1).to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        let cid = blake3_cid(DOMAIN_EPOCH, b"lossless-256-bit-cid");
        let h_from_cid = Hash::from(cid);
        assert_eq!(h_from_cid.as_ref(), cid.as_bytes());
        assert_eq!(h_from_cid.to_string(), cid.to_hex());

        // Human-readable JSON: 64-char strict lowercase hex.
        let json = serde_json::to_string(&h_from_cid).expect("hash json");
        assert_eq!(json, format!("\"{}\"", cid.to_hex()));
        let parsed: Hash = serde_json::from_str(&json).expect("hash parse json");
        assert_eq!(parsed, h_from_cid);
        assert!(serde_json::from_str::<Hash>("\"0000\"").is_err());
        assert!(serde_json::from_str::<Hash>(&json.to_uppercase()).is_err());
        assert!(
            serde_json::from_str::<Hash>(
                "\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\""
            )
            .is_err()
        );

        // Non-human-readable DAG-CBOR: exact 32-byte bstr (major type 2: 0x58 0x20 + 32 bytes = 34 B).
        let cbor = to_dag_cbor(&h_from_cid).expect("hash dag-cbor");
        assert_eq!(cbor.len(), 34);
        assert_eq!(cbor[0], 0x58);
        assert_eq!(cbor[1], 0x20);
        assert_eq!(&cbor[2..], cid.as_bytes());
        let decoded_cbor: Hash = from_dag_cbor(&cbor).expect("hash decode dag-cbor");
        assert_eq!(decoded_cbor, h_from_cid);

        // Exact Lean 4 reference vectors from boundary-001 (board #22).
        let succ101 = successor_commitment_hash(101);
        assert_eq!(
            succ101.to_hex(),
            "a131b9c102e1b0aa3cdfd228d92043ff06b72a415aad5993793f7baa5fff2141"
        );

        let ep = EpochHeader {
            author: 10,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: 900,
            root_hash: Hash::from_u64(0x2329),
            sig: Sig {
                signer: 10,
                payload_hash: Hash::ZERO,
                tag: 3,
            },
        };
        assert_eq!(
            epoch_payload_hash(&ep).to_hex(),
            "21fab9cf1438d3e12d1041ff1f409594d269e6837b4ee438d4043039ce9e3ef2"
        );

        let rm = RootManifest {
            epoch: 2,
            root_did: 100,
            manifest_hash: Hash::from_u64(0xc352),
            prev_manifest_hash: Some(Hash::from_u64(0xc351)),
            successor_commitment: succ101,
            guardians: vec![
                GuardianEntry {
                    did: 401,
                    gclass: GuardianClass::Human,
                },
                GuardianEntry {
                    did: 402,
                    gclass: GuardianClass::Device,
                },
                GuardianEntry {
                    did: 403,
                    gclass: GuardianClass::Human,
                },
            ],
            guardian_threshold: 2,
            carried_devices: vec![100, 101, 102, 500],
            recovery_delay_epochs: 72,
            veto_cooldown_epochs: 24,
            sig: Sig {
                signer: 100,
                payload_hash: Hash::ZERO,
                tag: 50,
            },
        };
        assert_eq!(
            root_manifest_payload_hash(&rm).to_hex(),
            "478fae4a111ade4cd710f95394c23d75c04fdc5d8fc382f12418711a8da97cbf"
        );

        let del = Delegation {
            cid: Hash::from_u64(0x03e8),
            issuer: 100,
            audience: 500,
            scope: vec![
                ScopeEntry {
                    action: 1,
                    resource_mask: 15,
                },
                ScopeEntry {
                    action: 2,
                    resource_mask: 3,
                },
            ],
            not_before: 500,
            expiry: 2000,
            parent_cid: None,
            sig: Sig {
                signer: 100,
                payload_hash: Hash::ZERO,
                tag: 1,
            },
        };
        assert_eq!(
            delegation_payload_hash(&del).to_hex(),
            "41390b4cb56b8b1d8888ab562a7110d8ea27a7744776b27cb1386a2fa6cc634e"
        );

        let wit = WitnessReceipt {
            witness: 201,
            subject: 500,
            epoch_hash: Hash::from_u64(0x2329),
            distance_cm: 120,
            timestamp: 980,
            sig: Sig {
                signer: 201,
                payload_hash: Hash::ZERO,
                tag: 21,
            },
        };
        assert_eq!(
            witness_payload_hash(&wit).to_hex(),
            "3460369afa062610092e89523a33487144535ec71e7fc4cdd46bf782c5356adb"
        );

        let pres = UserPresenceAttestation {
            authenticator: 301,
            subject: 500,
            challenge_hash: Hash::from_u64(0x1b59),
            attested_at: 995,
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: Hash::ZERO,
                tag: 41,
            },
        };
        assert_eq!(
            presence_payload_hash(&pres).to_hex(),
            "016f112f03005526a8cc5edffb92465bccdea17be167beff738cef43d2ed2085"
        );
    }

    #[test]
    fn sig_alg_ordering_and_ed25519_agile_compat() {
        assert!(!SigAlg::Ed25519.is_post_quantum());
        assert!(SigAlg::MlDsa44.is_post_quantum());
        assert!(SigAlg::HybridEd25519MlDsa44.is_post_quantum());

        assert!(SigAlg::Ed25519.meets_minimum(SigAlg::Ed25519));
        assert!(!SigAlg::Ed25519.meets_minimum(SigAlg::MlDsa44));
        assert!(!SigAlg::Ed25519.meets_minimum(SigAlg::HybridEd25519MlDsa44));

        assert!(SigAlg::MlDsa44.meets_minimum(SigAlg::Ed25519));
        assert!(SigAlg::MlDsa44.meets_minimum(SigAlg::MlDsa44));
        assert!(!SigAlg::MlDsa44.meets_minimum(SigAlg::HybridEd25519MlDsa44));

        assert!(SigAlg::HybridEd25519MlDsa44.meets_minimum(SigAlg::Ed25519));
        assert!(SigAlg::HybridEd25519MlDsa44.meets_minimum(SigAlg::MlDsa44));
        assert!(SigAlg::HybridEd25519MlDsa44.meets_minimum(SigAlg::HybridEd25519MlDsa44));

        // Ed25519 AgileKeypair is 100% compatible with classic DaemonKeypair and wire bytes.
        let seed = [0x42u8; 32];
        let classic_kp = DaemonKeypair::from_seed(1, seed);
        let agile_kp = AgileKeypair::from_seed(1, SigAlg::Ed25519, seed).expect("ed25519 agile");
        assert_eq!(
            agile_kp
                .ed25519_keypair()
                .expect("ed kp")
                .public_key_bytes(),
            classic_kp.public_key_bytes()
        );
        let pk = agile_kp.public_key();
        assert_eq!(
            PublicKeyMaterial::from_tagged_bytes(&pk.to_tagged_bytes()).expect("tagged pk"),
            pk
        );
        assert_eq!(
            compute_successor_commitment_agile(&pk),
            compute_successor_commitment(&classic_kp.public_key_bytes())
        );
        assert!(verify_successor_commitment_agile(
            &compute_successor_commitment(&classic_kp.public_key_bytes()),
            &pk
        ));

        let body = DelegationBody {
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0xFF,
            }],
            not_before: 10,
            expiry: 100,
            parent_cid: None,
        };
        let d_classic = SignedDelegation::sign(&classic_kp, body.clone()).expect("classic sign");
        let d_agile = SignedDelegation::sign_agile(&agile_kp, body).expect("agile sign");
        assert_eq!(d_classic, d_agile);
        assert_eq!(
            d_classic.encode_dag_cbor().expect("cbor classic"),
            d_agile.encode_dag_cbor().expect("cbor agile")
        );

        // Classic verify() must reject any dual-signature discrepancy between `signature` and
        // `pq_signature: Some(SignatureMaterial::Ed25519(s2))` while accepting identical bytes.
        let mut d_same_pq = d_classic.clone();
        d_same_pq.pq_signature = Some(SignatureMaterial::Ed25519(d_classic.signature));
        d_same_pq
            .verify(&classic_kp.verifying_key())
            .expect("identical Ed25519 pq_signature matches classic signature");
        let mut d_mismatch_pq = d_classic.clone();
        let mut forged_sig = d_classic.signature;
        forged_sig[0] ^= 0xFF;
        d_mismatch_pq.pq_signature = Some(SignatureMaterial::Ed25519(forged_sig));
        assert!(matches!(
            d_mismatch_pq.verify(&classic_kp.verifying_key()),
            Err(CryptoError::InvalidSignatureMaterial(_))
        ));

        let raw_sig = agile_kp
            .sign_raw(b"daemon-mesh/raw-test", b"hello")
            .expect("sign raw");
        verify_agile_raw(&pk, b"daemon-mesh/raw-test", b"hello", &raw_sig).expect("verify raw");
        assert!(verify_agile_raw(&pk, b"daemon-mesh/raw-test", b"tampered", &raw_sig).is_err());

        #[cfg(not(feature = "pq-mldsa"))]
        {
            assert!(matches!(
                AgileKeypair::from_seed(2, SigAlg::MlDsa44, seed),
                Err(CryptoError::UnsupportedAlgorithm(SigAlg::MlDsa44))
            ));
            assert!(matches!(
                AgileKeypair::from_seed(3, SigAlg::HybridEd25519MlDsa44, seed),
                Err(CryptoError::UnsupportedAlgorithm(
                    SigAlg::HybridEd25519MlDsa44
                ))
            ));
            let fake_ml_pk = PublicKeyMaterial::MlDsa44(vec![0u8; ML_DSA_44_PK_BYTES]);
            let fake_ml_sig = SignatureMaterial::MlDsa44(vec![0u8; ML_DSA_44_SIG_BYTES]);
            assert!(matches!(
                verify_agile_raw(&fake_ml_pk, b"dom", b"msg", &fake_ml_sig),
                Err(CryptoError::UnsupportedAlgorithm(SigAlg::MlDsa44))
            ));
        }
    }

    #[cfg(feature = "pq-mldsa")]
    #[test]
    fn miri_deterministic_pq_mldsa_and_hybrid_sign_verify() {
        // Deterministic ML-DSA-44 and Hybrid Ed25519+ML-DSA-44 sign/verify + tamper checks
        // (zero OS RNG syscalls; safe under Miri).
        let seed_ml = [0x11u8; 32];
        let seed_hyb = [0x22u8; 32];
        let kp_ml = AgileKeypair::from_seed(10, SigAlg::MlDsa44, seed_ml).expect("ml-dsa-44 kp");
        let kp_hyb =
            AgileKeypair::from_seed(20, SigAlg::HybridEd25519MlDsa44, seed_hyb).expect("hybrid kp");

        let pk_ml = kp_ml.public_key();
        let pk_hyb = kp_hyb.public_key();
        assert_eq!(pk_ml.to_tagged_bytes().len(), 1 + ML_DSA_44_PK_BYTES);
        assert_eq!(pk_hyb.to_tagged_bytes().len(), 1 + HYBRID_PK_BYTES);
        assert_eq!(
            PublicKeyMaterial::from_tagged_bytes(&pk_ml.to_tagged_bytes()).expect("ml pk rt"),
            pk_ml
        );
        assert_eq!(
            PublicKeyMaterial::from_tagged_bytes(&pk_hyb.to_tagged_bytes()).expect("hyb pk rt"),
            pk_hyb
        );

        // Deterministic ML-DSA-44 round-trip.
        let sig_ml_1 = kp_ml
            .sign_raw(b"daemon-mesh/pq-test", b"payload")
            .expect("sign ml 1");
        let sig_ml_2 = kp_ml
            .sign_raw(b"daemon-mesh/pq-test", b"payload")
            .expect("sign ml 2");
        assert_eq!(
            sig_ml_1, sig_ml_2,
            "ML-DSA-44 signing must be 100% deterministic"
        );
        assert_eq!(sig_ml_1.to_tagged_bytes().len(), 1 + ML_DSA_44_SIG_BYTES);
        assert_eq!(
            SignatureMaterial::from_tagged_bytes(&sig_ml_1.to_tagged_bytes()).expect("ml sig rt"),
            sig_ml_1
        );
        verify_agile_raw(&pk_ml, b"daemon-mesh/pq-test", b"payload", &sig_ml_1)
            .expect("verify ml-dsa-44");

        // Algorithm mismatch rejection.
        let kp_ed = AgileKeypair::from_seed(30, SigAlg::Ed25519, [0x33u8; 32]).expect("ed kp");
        assert!(matches!(
            verify_agile_raw(
                &kp_ed.public_key(),
                b"daemon-mesh/pq-test",
                b"payload",
                &sig_ml_1
            ),
            Err(CryptoError::AlgorithmMismatch {
                key_alg: SigAlg::Ed25519,
                sig_alg: SigAlg::MlDsa44
            })
        ));

        // Deterministic Hybrid Ed25519 + ML-DSA-44 strict AND-combiner.
        let sig_hyb = kp_hyb
            .sign_raw(b"daemon-mesh/pq-test", b"hybrid-payload")
            .expect("sign hybrid");
        assert_eq!(sig_hyb.to_tagged_bytes().len(), 1 + HYBRID_SIG_BYTES);
        verify_agile_raw(&pk_hyb, b"daemon-mesh/pq-test", b"hybrid-payload", &sig_hyb)
            .expect("verify hybrid");

        // Tamper on Ed25519 half ONLY must be rejected.
        let mut tamper_ed = sig_hyb.clone();
        if let SignatureMaterial::HybridEd25519MlDsa44 {
            ref mut ed25519, ..
        } = tamper_ed
        {
            ed25519[0] ^= 0x01;
        }
        assert!(matches!(
            verify_agile_raw(
                &pk_hyb,
                b"daemon-mesh/pq-test",
                b"hybrid-payload",
                &tamper_ed
            ),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Tamper on ML-DSA-44 half ONLY must be rejected.
        let mut tamper_ml = sig_hyb.clone();
        if let SignatureMaterial::HybridEd25519MlDsa44 {
            ref mut ml_dsa_44, ..
        } = tamper_ml
        {
            ml_dsa_44[17] ^= 0x80;
        }
        assert!(matches!(
            verify_agile_raw(
                &pk_hyb,
                b"daemon-mesh/pq-test",
                b"hybrid-payload",
                &tamper_ml
            ),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Cross-protocol replay: classic Ed25519 sig from the hybrid's IDENTICAL Ed25519 key
        // (valid under classic verify_agile_raw) cannot satisfy the hybrid Ed25519 half
        // due to `DOMAIN_HYBRID_ED25519_PREFIX` separation.
        let ed_from_hyb = kp_hyb.ed25519_keypair().expect("hybrid has ed25519 kp");
        let ed_from_hyb_pk = PublicKeyMaterial::Ed25519(ed_from_hyb.public_key_bytes());
        let raw_transcript =
            sig_alg::raw_signing_transcript(b"daemon-mesh/pq-test", b"hybrid-payload");
        let raw_ed = ed_from_hyb.sign_raw_transcript(&raw_transcript);
        verify_agile_raw(
            &ed_from_hyb_pk,
            b"daemon-mesh/pq-test",
            b"hybrid-payload",
            &SignatureMaterial::Ed25519(raw_ed),
        )
        .expect("standalone ed sig must verify under identical Ed25519 public key");
        if let SignatureMaterial::HybridEd25519MlDsa44 { ml_dsa_44, .. } = sig_hyb {
            let replayed = SignatureMaterial::HybridEd25519MlDsa44 {
                ed25519: raw_ed,
                ml_dsa_44,
            };
            assert!(matches!(
                verify_agile_raw(
                    &pk_hyb,
                    b"daemon-mesh/pq-test",
                    b"hybrid-payload",
                    &replayed
                ),
                Err(CryptoError::InvalidSignature(_))
            ));
        }

        // Ed25519 -> HybridEd25519MlDsa44 successor commitment transition.
        let comm_hyb = compute_successor_commitment_agile(&pk_hyb);
        assert!(verify_successor_commitment_agile(&comm_hyb, &pk_hyb));
        assert!(!verify_successor_commitment_agile(&comm_hyb, &pk_ml));
        assert!(!verify_successor_commitment_agile(&Cid([0u8; 32]), &pk_hyb));

        // RootManifest signed by classic Ed25519 committing to HybridEd25519MlDsa44 successor,
        // followed by epoch-1 RootManifest signed by HybridEd25519MlDsa44!
        let mut reg = KeyRegistry::new();
        reg.register_agile_keypair(&kp_ed);
        reg.register_agile_keypair(&kp_hyb);
        reg.register_agile_keypair(&kp_ml);
        assert_eq!(reg.sig_alg(30), Some(SigAlg::Ed25519));
        assert_eq!(reg.sig_alg(20), Some(SigAlg::HybridEd25519MlDsa44));
        assert_eq!(reg.sig_alg(10), Some(SigAlg::MlDsa44));

        let m0 = SignedRootManifest::sign_agile(
            &kp_ed,
            RootManifestBody {
                epoch: 0,
                root_did: 30,
                prev_manifest_cid: None,
                successor_commitment: comm_hyb,
                guardians: vec![GuardianEntry {
                    did: 10,
                    gclass: GuardianClass::Human,
                }],
                guardian_threshold: 1,
                carried_devices: vec![20],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        )
        .expect("sign ed25519 m0");
        m0.verify_agile_with_registry(&reg).expect("verify m0");

        let comm_next = compute_successor_commitment_agile(&pk_ml);
        let m1 = SignedRootManifest::sign_agile(
            &kp_hyb,
            RootManifestBody {
                epoch: 1,
                root_did: 20,
                prev_manifest_cid: Some(m0.cid),
                successor_commitment: comm_next,
                guardians: vec![GuardianEntry {
                    did: 10,
                    gclass: GuardianClass::Human,
                }],
                guardian_threshold: 1,
                carried_devices: vec![20],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        )
        .expect("sign hybrid m1");
        assert_eq!(m1.sig_alg(), SigAlg::HybridEd25519MlDsa44);
        let m1_cbor = m1.encode_dag_cbor().expect("encode hybrid m1");
        let m1_dec = SignedRootManifest::decode_dag_cbor(&m1_cbor).expect("decode hybrid m1");
        assert_eq!(m1_dec, m1);
        m1_dec
            .verify_agile_with_registry(&reg)
            .expect("verify hybrid m1");
    }

    #[cfg(feature = "pq-mldsa")]
    #[test]
    fn pq_mldsa_and_hybrid_capability_bundle_admission() {
        let kp_root =
            AgileKeypair::from_u64_seed(1, SigAlg::HybridEd25519MlDsa44, 777).expect("hybrid root");
        let kp_w1 = AgileKeypair::from_u64_seed(10, SigAlg::MlDsa44, 777).expect("ml w1");
        let kp_w2 =
            AgileKeypair::from_u64_seed(11, SigAlg::HybridEd25519MlDsa44, 777).expect("hybrid w2");
        let kp_auth = AgileKeypair::from_u64_seed(301, SigAlg::HybridEd25519MlDsa44, 777)
            .expect("hybrid auth");

        let mut reg = KeyRegistry::new();
        reg.register_agile_keypair(&kp_root);
        reg.register_agile_keypair(&kp_w1);
        reg.register_agile_keypair(&kp_w2);
        reg.register_agile_keypair(&kp_auth);

        let d1 = SignedDelegation::sign_agile(
            &kp_root,
            DelegationBody {
                issuer: 1,
                audience: 2,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0x0F,
                }],
                not_before: 10,
                expiry: 500,
                parent_cid: None,
            },
        )
        .expect("hybrid delegation");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"pq-epoch-anchor");
        let w1 = SignedWitnessReceipt::sign_agile(
            &kp_w1,
            WitnessReceiptBody {
                witness: 10,
                subject: 2,
                epoch_cid,
                distance_cm: 95,
                timestamp: 99,
            },
        )
        .expect("ml witness 1");
        let w2 = SignedWitnessReceipt::sign_agile(
            &kp_w2,
            WitnessReceiptBody {
                witness: 11,
                subject: 2,
                epoch_cid,
                distance_cm: 120,
                timestamp: 100,
            },
        )
        .expect("hybrid witness 2");

        let chal_cid = blake3_cid(DOMAIN_USER_PRESENCE, b"pq-challenge");
        let presence = SignedUserPresenceAttestation::sign_agile(
            &kp_auth,
            UserPresenceBody {
                authenticator: 301,
                subject: 2,
                challenge_cid: chal_cid,
                attested_at: 98,
                user_verified: true,
            },
        )
        .expect("hybrid presence");

        let bundle = CapabilityBundle {
            chain: vec![d1],
            witnesses: vec![w1, w2],
            history_merkle_root: Some(epoch_cid),
            presence: Some(presence),
        };
        let bytes = bundle.encode_dag_cbor().expect("encode pq bundle");
        let decoded = CapabilityBundle::decode_dag_cbor(&bytes).expect("decode pq bundle");
        assert_eq!(decoded, bundle);

        // Effective SigAlg across Hybrid + MlDsa44 + Hybrid + Hybrid is MlDsa44 (weakest PQ alg).
        let eff = decoded.verify_all_agile(&reg).expect("verify_all_agile");
        assert_eq!(eff, SigAlg::MlDsa44);
        assert!(eff.is_post_quantum());

        // End-to-end symbolic projection + PolicyKernel::admit!
        let (sym_chain, sym_wits, sym_pres, oracle) =
            decoded.verify_to_symbolic_with_presence_agile(&reg);
        let anchor_hash = Hash::from(epoch_cid);
        let st = NodeState {
            local_clock: 100,
            revoked_cids: vec![],
            revoked_dids: vec![],
            trusted_witnesses: vec![10, 11],
            trusted_authenticators: vec![301],
            known_epochs: vec![EpochHeader {
                author: 1,
                seq: 0,
                parents: vec![],
                witness_countersigs: vec![],
                timestamp: 90,
                root_hash: anchor_hash,
                sig: Sig {
                    signer: 1,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            }],
            equivocators: vec![],
            quorum_k: 2,
            max_chain_depth: 5,
            radius_cm: 300,
            max_witness_age_sec: 30,
            max_presence_age_sec: 30,
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ONE,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: vec![],
        };
        let req = IntentRequest {
            request_id: 77,
            invoker: 2,
            tier: Tier::High,
            required_scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0x03,
            }],
            now: 100,
            chain: sym_chain,
            witnesses: sym_wits,
            causal_anchor: Some(anchor_hash),
            intent_challenge_hash: Hash::from(chal_cid),
            presence: sym_pres,
            policy_forbid_flag: false,
            intent_root_epoch: 0,
            manifest_epoch: 0,
        };
        assert_eq!(admit(&oracle, &st, &req), Decision::Permit);

        // Also test SignedGuardianApproval, SignedRecoveryVeto, and SignedRevocation agile round-trips.
        let app = SignedGuardianApproval::sign_agile(
            &kp_w1,
            GuardianApprovalBody {
                guardian: 10,
                target_epoch: 1,
                target_manifest_cid: epoch_cid,
            },
        )
        .expect("ml approval");
        app.verify_agile_with_registry(&reg)
            .expect("verify ml approval");

        let veto = SignedRecoveryVeto::sign_agile(
            &kp_root,
            RecoveryVetoBody {
                root_did: 1,
                epoch: 0,
                target_manifest_cid: epoch_cid,
                veto_checkpoint_epoch: 12,
            },
        )
        .expect("hybrid veto");
        veto.verify_agile_with_registry(&reg)
            .expect("verify hybrid veto");

        let rev = SignedRevocation::sign_agile(
            &kp_root,
            RevocationBody {
                target_cid: Some(epoch_cid),
                target_did: None,
                issuer: 1,
                timestamp: 100,
            },
        )
        .expect("hybrid rev");
        rev.verify_agile_with_registry(&reg)
            .expect("verify hybrid rev");
    }

    #[test]
    fn ct_eq_bytes_and_zeroize_on_drop_traits_enforced() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        fn assert_send_sync<T: Send + Sync>() {}

        assert_zeroize_on_drop::<DaemonKeypair>();
        assert_zeroize_on_drop::<AgileKeypair>();
        assert_zeroize_on_drop::<SoftwareSigner>();
        assert_zeroize_on_drop::<MockHardwareEnclaveSigner>();

        assert_send_sync::<SoftwareSigner>();
        assert_send_sync::<MockHardwareEnclaveSigner>();

        assert!(ct_eq_bytes(b"", b""));
        assert!(ct_eq_bytes(b"daemon-mesh-v008", b"daemon-mesh-v008"));
        assert!(!ct_eq_bytes(b"daemon-mesh-v008", b"daemon-mesh-v007"));
        assert!(!ct_eq_bytes(b"Xaemon-mesh-v008", b"daemon-mesh-v008"));
        assert!(!ct_eq_bytes(b"short", b"longer"));
        assert!(!ct_eq_bytes(b"", b"\x00"));
    }

    #[test]
    fn software_signer_and_all_sign_with_backend_envelopes_ed25519() {
        let seed = [0x41u8; 32];
        let sw = SoftwareSigner::from_seed(1, SigAlg::Ed25519, seed).expect("sw signer");
        let agile = AgileKeypair::from_seed(1, SigAlg::Ed25519, seed).expect("agile kp");
        assert_eq!(sw.did(), 1);
        assert_eq!(sw.alg(), SigAlg::Ed25519);
        assert_eq!(sw.public_key(), agile.public_key());
        assert!(sw.hardware_attestation().is_none());

        let mut reg = KeyRegistry::new();
        reg.register_signer(&sw);

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"epoch-0");
        let chal_cid = blake3_cid(DOMAIN_USER_PRESENCE, b"chal-0");
        let succ_commit = compute_successor_commitment_agile(&sw.public_key());

        // SignedDelegation parity with sign_agile
        let del_body = DelegationBody {
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0x0F,
            }],
            not_before: 10,
            expiry: 200,
            parent_cid: None,
        };
        let del_backend = SignedDelegation::sign_with_backend(&sw, del_body.clone()).expect("del");
        del_backend
            .verify_agile_with_registry(&reg)
            .expect("verify del");

        // SignedRootManifest zero-commitment rejection (no curve op; runs under Miri too).
        let zero_manifest = SignedRootManifest::sign_with_backend(
            &sw,
            RootManifestBody {
                epoch: 0,
                root_did: 1,
                prev_manifest_cid: None,
                successor_commitment: Cid([0u8; 32]),
                guardians: vec![],
                guardian_threshold: 0,
                carried_devices: vec![2],
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            },
        );
        assert!(matches!(
            zero_manifest,
            Err(CryptoError::EmptySuccessorCommitment)
        ));

        // Full sweep across all 8 Signed* envelope types (skipped under Miri to avoid 16x
        // redundant curve25519 scalar multiplies across 16 entropy seeds).
        if !cfg!(miri) {
            let del_agile = SignedDelegation::sign_agile(&agile, del_body).expect("del agile");
            assert_eq!(del_backend, del_agile);

            // SignedWitnessReceipt
            let wit = SignedWitnessReceipt::sign_with_backend(
                &sw,
                WitnessReceiptBody {
                    witness: 1,
                    subject: 2,
                    epoch_cid,
                    distance_cm: 120,
                    timestamp: 100,
                },
            )
            .expect("wit");
            wit.verify_agile_with_registry(&reg).expect("verify wit");

            // SignedEpochHeader
            let ep = SignedEpochHeader::sign_with_backend(
                &sw,
                EpochHeaderBody {
                    author: 1,
                    seq: 0,
                    parents: vec![],
                    timestamp: 95,
                    root_cid: epoch_cid,
                },
                vec![wit],
            )
            .expect("ep");
            ep.verify_agile_with_registry(&reg).expect("verify ep");

            // SignedUserPresenceAttestation
            let up = SignedUserPresenceAttestation::sign_with_backend(
                &sw,
                UserPresenceBody {
                    authenticator: 1,
                    subject: 2,
                    challenge_cid: chal_cid,
                    attested_at: 99,
                    user_verified: true,
                },
            )
            .expect("up");
            up.verify_agile_with_registry(&reg).expect("verify up");

            // SignedRevocation
            let rev = SignedRevocation::sign_with_backend(
                &sw,
                RevocationBody {
                    target_cid: Some(del_backend.cid),
                    target_did: None,
                    issuer: 1,
                    timestamp: 101,
                },
            )
            .expect("rev");
            rev.verify_agile_with_registry(&reg).expect("verify rev");

            let manifest = SignedRootManifest::sign_with_backend(
                &sw,
                RootManifestBody {
                    epoch: 0,
                    root_did: 1,
                    prev_manifest_cid: None,
                    successor_commitment: succ_commit,
                    guardians: vec![GuardianEntry {
                        did: 10,
                        gclass: GuardianClass::Human,
                    }],
                    guardian_threshold: 1,
                    carried_devices: vec![2],
                    recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                    veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
                },
            )
            .expect("manifest");
            manifest
                .verify_agile_with_registry(&reg)
                .expect("verify manifest");

            // SignedGuardianApproval
            let app = SignedGuardianApproval::sign_with_backend(
                &sw,
                GuardianApprovalBody {
                    guardian: 1,
                    target_epoch: 1,
                    target_manifest_cid: manifest.cid,
                },
            )
            .expect("approval");
            app.verify_agile_with_registry(&reg)
                .expect("verify approval");

            // SignedRecoveryVeto
            let veto = SignedRecoveryVeto::sign_with_backend(
                &sw,
                RecoveryVetoBody {
                    root_did: 1,
                    epoch: 0,
                    target_manifest_cid: manifest.cid,
                    veto_checkpoint_epoch: 12,
                },
            )
            .expect("veto");
            veto.verify_agile_with_registry(&reg).expect("verify veto");
        }
    }

    #[test]
    fn mock_hardware_enclave_monotonic_counter_presence_gate_and_attestation_ed25519() {
        let seed = [0x55u8; 32];
        let att_key = [0xA5u8; 32];

        // EnclaveKind::Software must be rejected by MockHardwareEnclaveSigner.
        assert!(matches!(
            MockHardwareEnclaveSigner::from_seed(
                7,
                SigAlg::Ed25519,
                seed,
                EnclaveKind::Software,
                att_key,
                false,
            ),
            Err(CryptoError::SigningFailed(_))
        ));

        let hsm = MockHardwareEnclaveSigner::from_seed(
            7,
            SigAlg::Ed25519,
            seed,
            EnclaveKind::SecureEnclave,
            att_key,
            true,
        )
        .expect("hsm ed25519");
        assert_eq!(hsm.backend(), EnclaveKind::SecureEnclave);
        assert!(hsm.requires_user_presence());
        assert!(!hsm.is_user_presence_authorized());
        assert_eq!(hsm.sign_counter(), 0);

        let att0 = hsm.hardware_attestation().expect("att0");
        assert_eq!(att0.backend, EnclaveKind::SecureEnclave);
        assert_eq!(att0.sign_counter, 0);
        assert_eq!(att0.key_cid, hsm.key_cid());
        assert!(verify_hardware_attestation(
            &att0,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));

        // Presence gate rejects signing and does NOT increment monotonic counter.
        let body = DelegationBody {
            issuer: 7,
            audience: 8,
            scope: vec![ScopeEntry {
                action: 2,
                resource_mask: 0x01,
            }],
            not_before: 1,
            expiry: 100,
            parent_cid: None,
        };
        assert!(matches!(
            SignedDelegation::sign_with_backend(&hsm, body.clone()),
            Err(CryptoError::UserPresenceRequired(7))
        ));
        assert!(matches!(
            hsm.sign_raw(b"daemon-mesh/test", b"locked"),
            Err(CryptoError::UserPresenceRequired(7))
        ));
        assert_eq!(hsm.sign_counter(), 0);

        // Authorize presence -> signing succeeds and monotonically increments counter.
        hsm.authorize_user_presence(true);
        assert!(hsm.is_user_presence_authorized());

        let del = SignedDelegation::sign_with_backend(&hsm, body.clone()).expect("hsm sign del");
        assert_eq!(hsm.sign_counter(), 1);
        let mut reg = KeyRegistry::new();
        reg.register_signer(&hsm);
        del.verify_agile_with_registry(&reg)
            .expect("verify hsm del");

        let expected_counter = if cfg!(miri) {
            1
        } else {
            let raw_sig = hsm.sign_raw(b"daemon-mesh/test", b"unlocked").expect("raw");
            verify_agile_raw(
                &hsm.public_key(),
                b"daemon-mesh/test",
                b"unlocked",
                &raw_sig,
            )
            .expect("verify hsm raw");
            2
        };
        assert_eq!(hsm.sign_counter(), expected_counter);

        let att2 = hsm.hardware_attestation().expect("att2");
        assert_eq!(att2.sign_counter, expected_counter);
        assert_ne!(att2.quote_mac, att0.quote_mac);
        assert!(verify_hardware_attestation(
            &att2,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));

        // DAG-CBOR round-trip of HardwareAttestation preserves quote verification.
        let cbor_att = to_dag_cbor(&att2).expect("cbor att");
        let decoded_att: HardwareAttestation = from_dag_cbor(&cbor_att).expect("decode att");
        assert_eq!(decoded_att, att2);
        assert!(verify_hardware_attestation(
            &decoded_att,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));

        // Tamper checks on HardwareAttestation fail closed.
        let mut bad_counter = att2;
        bad_counter.sign_counter = expected_counter - 1;
        assert!(!verify_hardware_attestation(
            &bad_counter,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));
        let mut bad_mac = att2;
        bad_mac.quote_mac[0] ^= 0x01;
        assert!(!verify_hardware_attestation(
            &bad_mac,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));
        let mut bad_backend = att2;
        bad_backend.backend = EnclaveKind::Tpm2;
        assert!(!verify_hardware_attestation(
            &bad_backend,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));
        let mut sw_backend = att2;
        sw_backend.backend = EnclaveKind::Software;
        assert!(!verify_hardware_attestation(
            &sw_backend,
            hsm.did(),
            &hsm.public_key(),
            &att_key
        ));
        let wrong_att_key = [0x5Au8; 32];
        assert!(!verify_hardware_attestation(
            &att2,
            hsm.did(),
            &hsm.public_key(),
            &wrong_att_key
        ));
        assert!(!verify_hardware_attestation(
            &att2,
            hsm.did() + 1,
            &hsm.public_key(),
            &att_key
        ));

        // Locking presence gate again rejects further signatures without advancing counter.
        hsm.authorize_user_presence(false);
        assert!(!hsm.is_user_presence_authorized());
        assert!(matches!(
            SignedDelegation::sign_with_backend(&hsm, body),
            Err(CryptoError::UserPresenceRequired(7))
        ));
        assert_eq!(hsm.sign_counter(), expected_counter);
    }

    #[cfg(feature = "pq-mldsa")]
    #[test]
    fn pq_mock_hardware_enclave_and_non_short_circuit_hybrid_verification() {
        let seed = [0x77u8; 32];
        let att_key = [0xB3u8; 32];

        // Test both MlDsa44 and HybridEd25519MlDsa44 in MockHardwareEnclaveSigner.
        let hsm_ml = MockHardwareEnclaveSigner::from_seed(
            31,
            SigAlg::MlDsa44,
            seed,
            EnclaveKind::Tpm2,
            att_key,
            false,
        )
        .expect("hsm mldsa");
        let rev = SignedRevocation::sign_with_backend(
            &hsm_ml,
            RevocationBody {
                target_cid: None,
                target_did: Some(99),
                issuer: 31,
                timestamp: 500,
            },
        )
        .expect("hsm ml rev");
        assert_eq!(hsm_ml.sign_counter(), 1);
        let mut reg = KeyRegistry::new();
        reg.register_signer(&hsm_ml);
        rev.verify_agile_with_registry(&reg)
            .expect("verify hsm ml rev");
        let ml_att = hsm_ml.hardware_attestation().expect("ml att");
        assert!(verify_hardware_attestation(
            &ml_att,
            31,
            &hsm_ml.public_key(),
            &att_key
        ));

        // Hybrid hardware enclave with user-presence latch.
        let hsm_hyb = MockHardwareEnclaveSigner::from_seed(
            32,
            SigAlg::HybridEd25519MlDsa44,
            seed,
            EnclaveKind::StrongBox,
            att_key,
            true,
        )
        .expect("hsm hybrid");
        assert!(matches!(
            hsm_hyb.sign_raw(b"daemon-mesh/hyb-ct", b"payload"),
            Err(CryptoError::UserPresenceRequired(32))
        ));
        assert_eq!(hsm_hyb.sign_counter(), 0);

        hsm_hyb.authorize_user_presence(true);
        let sig = hsm_hyb
            .sign_raw(b"daemon-mesh/hyb-ct", b"payload")
            .expect("hsm hybrid sign");
        assert_eq!(hsm_hyb.sign_counter(), 1);
        let pk = hsm_hyb.public_key();
        verify_agile_raw(&pk, b"daemon-mesh/hyb-ct", b"payload", &sig)
            .expect("valid hybrid verifies");

        // Verify all 4 truth-table combinations of non-short-circuiting hybrid verification:
        // (ed_ok, ml_ok) must ALWAYS evaluate BOTH halves independently and combine via `&`.
        let transcript = sig_alg::raw_signing_transcript(b"daemon-mesh/hyb-ct", b"payload");
        let (
            PublicKeyMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_pk,
                ml_dsa_44: ml_pk,
            },
            SignatureMaterial::HybridEd25519MlDsa44 {
                ed25519: ed_sig,
                ml_dsa_44: ml_sig,
            },
        ) = (&pk, &sig)
        else {
            panic!("expected HybridEd25519MlDsa44 key and signature");
        };

        // Case 1: valid Ed25519 + valid ML-DSA-44 -> (true, true) -> Ok
        let (c_ed, c_ml) =
            sig_alg::verify_hybrid_pair_choices(ed_pk, ml_pk, &transcript, ed_sig, ml_sig)
                .expect("pair choices 1");
        assert!(bool::from(c_ed) && bool::from(c_ml));

        // Case 2: tampered Ed25519 + valid ML-DSA-44 -> (false, true) -> Err(InvalidSignature)
        // Proves ML-DSA-44 STILL executes and yields `true` even though Ed25519 failed!
        let mut bad_ed = *ed_sig;
        bad_ed[0] ^= 0x80;
        let (c_ed, c_ml) =
            sig_alg::verify_hybrid_pair_choices(ed_pk, ml_pk, &transcript, &bad_ed, ml_sig)
                .expect("pair choices 2");
        assert!(!bool::from(c_ed) && bool::from(c_ml));
        let tampered_ed_sig = SignatureMaterial::HybridEd25519MlDsa44 {
            ed25519: bad_ed,
            ml_dsa_44: ml_sig.clone(),
        };
        assert!(matches!(
            verify_agile_raw(&pk, b"daemon-mesh/hyb-ct", b"payload", &tampered_ed_sig),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Case 3: valid Ed25519 + tampered ML-DSA-44 -> (true, false) -> Err(InvalidSignature)
        let mut bad_ml = ml_sig.clone();
        bad_ml[0] ^= 0x80;
        let (c_ed, c_ml) =
            sig_alg::verify_hybrid_pair_choices(ed_pk, ml_pk, &transcript, ed_sig, &bad_ml)
                .expect("pair choices 3");
        assert!(bool::from(c_ed) && !bool::from(c_ml));
        let tampered_ml_sig = SignatureMaterial::HybridEd25519MlDsa44 {
            ed25519: *ed_sig,
            ml_dsa_44: bad_ml.clone(),
        };
        assert!(matches!(
            verify_agile_raw(&pk, b"daemon-mesh/hyb-ct", b"payload", &tampered_ml_sig),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Case 4: tampered Ed25519 + tampered ML-DSA-44 -> (false, false) -> Err(InvalidSignature)
        let (c_ed, c_ml) =
            sig_alg::verify_hybrid_pair_choices(ed_pk, ml_pk, &transcript, &bad_ed, &bad_ml)
                .expect("pair choices 4");
        assert!(!bool::from(c_ed) && !bool::from(c_ml));
        let tampered_both_sig = SignatureMaterial::HybridEd25519MlDsa44 {
            ed25519: bad_ed,
            ml_dsa_44: bad_ml,
        };
        assert!(matches!(
            verify_agile_raw(&pk, b"daemon-mesh/hyb-ct", b"payload", &tampered_both_sig),
            Err(CryptoError::InvalidSignature(_))
        ));
    }

    #[cfg(feature = "pq-mldsa")]
    #[test]
    fn miri_fast_pq_mldsa_single_sign_verify() {
        // Minimal 1-keygen / 1-sign / 2-verify HybridEd25519MlDsa44 Miri smoke test
        // (zero OS RNG syscalls; exercises MockHardwareEnclaveSigner, ZeroizeOnDrop,
        // fips204 ML-DSA-44, and non-short-circuiting subtle::Choice combiner under Miri).
        let att_key = [0x33u8; 32];
        let hsm = MockHardwareEnclaveSigner::from_seed(
            20,
            SigAlg::HybridEd25519MlDsa44,
            [0x22u8; 32],
            EnclaveKind::SimulatedTee,
            att_key,
            true,
        )
        .expect("hybrid hsm");
        assert!(matches!(
            hsm.sign_raw(b"daemon-mesh/miri-pq", b"hybrid-msg"),
            Err(CryptoError::UserPresenceRequired(20))
        ));
        hsm.authorize_user_presence(true);
        let pk = hsm.public_key();
        let sig = hsm
            .sign_raw(b"daemon-mesh/miri-pq", b"hybrid-msg")
            .expect("sign hybrid");
        assert_eq!(hsm.sign_counter(), 1);
        let att = hsm.hardware_attestation().expect("att");
        assert!(verify_hardware_attestation(&att, 20, &pk, &att_key));
        verify_agile_raw(&pk, b"daemon-mesh/miri-pq", b"hybrid-msg", &sig)
            .expect("verify hybrid under Miri");

        // Exercise non-short-circuiting failure path (tampered Ed25519 half still runs ML-DSA-44).
        if let SignatureMaterial::HybridEd25519MlDsa44 {
            mut ed25519,
            ml_dsa_44,
        } = sig
        {
            ed25519[0] ^= 0x01;
            let tampered = SignatureMaterial::HybridEd25519MlDsa44 { ed25519, ml_dsa_44 };
            assert!(matches!(
                verify_agile_raw(&pk, b"daemon-mesh/miri-pq", b"hybrid-msg", &tampered),
                Err(CryptoError::InvalidSignature(_))
            ));
        }
    }
}
