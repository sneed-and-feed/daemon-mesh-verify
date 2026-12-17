//! `sim-core` — 1:1 Rust mirror of Lean 4 `DaemonSpec`, real Ed25519/BLAKE3/DAG-CBOR
//! wire cryptography, typed A2A v1.0 framing, and golden vector deserialization.

#![forbid(unsafe_code)]

pub mod a2a;
pub mod cbor;
pub mod crypto;
pub mod dolev_yao;
pub mod kernel;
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
    blake3_cid, compute_successor_commitment, decode_hex, decode_hex_32, encode_hex, verify_cid,
    verify_ed25519, verify_successor_commitment, verifying_key_from_hex,
};
pub use dolev_yao::{
    ListOracle, SignedPayload, VerifyOracle, delegation_payload_hash, epoch_payload_hash,
    guardian_approval_payload_hash, payload_hash, presence_payload_hash,
    recovery_veto_payload_hash, revocation_payload_hash, root_manifest_payload_hash,
    root_transition_payload_hash, successor_commitment_hash, verify_sig, witness_payload_hash,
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
            root_hash: 500,
            sig: Sig {
                signer: 1,
                payload_hash: 0,
                tag: 1,
            },
        };
        genesis.sig.payload_hash = epoch_payload_hash(&genesis);
        oracle.insert(1, genesis.sig.payload_hash);

        let mut del = Delegation {
            cid: 77,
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
                payload_hash: 0,
                tag: 1,
            },
        };
        del.sig.payload_hash = delegation_payload_hash(&del);
        oracle.insert(1, del.sig.payload_hash);

        let mut w1 = WitnessReceipt {
            witness: 10,
            subject: 2,
            epoch_hash: 500,
            distance_cm: 120,
            timestamp: 99,
            sig: Sig {
                signer: 10,
                payload_hash: 0,
                tag: 1,
            },
        };
        w1.sig.payload_hash = witness_payload_hash(&w1);
        oracle.insert(10, w1.sig.payload_hash);

        let mut w2 = WitnessReceipt {
            witness: 11,
            subject: 2,
            epoch_hash: 500,
            distance_cm: 140,
            timestamp: 100,
            sig: Sig {
                signer: 11,
                payload_hash: 0,
                tag: 2,
            },
        };
        w2.sig.payload_hash = witness_payload_hash(&w2);
        oracle.insert(11, w2.sig.payload_hash);

        let mut att = UserPresenceAttestation {
            authenticator: 301,
            subject: 2,
            challenge_hash: 7777,
            attested_at: 98,
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: 0,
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
            active_manifest_hash: 9001,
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
            causal_anchor: Some(500),
            intent_challenge_hash: 7777,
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
            root_hash: 999,
            sig: Sig {
                signer: 1,
                payload_hash: 0,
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
            revoked_cids: vec![1, 2],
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
            active_manifest_hash: 0,
            active_successor_commitment: 1,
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
            revoked_cids: vec![2, 3],
            revoked_dids: vec![11],
            equivocators: vec![51],
            ..base.clone()
        };
        let peer_b = NodeState {
            local_clock: 15,
            revoked_cids: vec![3, 4],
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
            history_merkle_root: Some(epoch_cid.to_hash53()),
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
        // Pinned digest verified identical across all 16 Miri entropy seeds (-Zmiri-many-seeds=0..16).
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
        fork_m0.manifest_hash ^= 0x55;
        fork_m0.sig.payload_hash = root_manifest_payload_hash(&fork_m0);
        oracle.insert(fork_m0.root_did, fork_m0.sig.payload_hash);
        let (st_eq, ev_eq) = ingest_root_manifest(&oracle, &st, &fork_m0);
        assert!(ev_eq.is_some());
        assert!(st_eq.root_equivocated);
        st.apply_root_state(st_eq.root_state());
        assert!(st.root_equivocated);
    }
}
