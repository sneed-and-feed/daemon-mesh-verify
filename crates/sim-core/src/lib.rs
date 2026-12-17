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
    CryptoError, DOMAIN_AGENT_CARD, DOMAIN_DELEGATION, DOMAIN_EPOCH, DOMAIN_REVOCATION,
    DOMAIN_USER_PRESENCE, DOMAIN_WITNESS, DOMAIN_WITNESS_SET, DaemonKeypair, DelegationBody,
    EpochHeaderBody, KeyRegistry, RevocationBody, SignedDelegation, SignedEpochHeader,
    SignedRevocation, SignedUserPresenceAttestation, SignedWitnessReceipt, UserPresenceBody,
    WitnessReceiptBody, blake3_cid, decode_hex, decode_hex_32, encode_hex, verify_cid,
    verify_ed25519, verifying_key_from_hex,
};
pub use dolev_yao::{
    ListOracle, SignedPayload, VerifyOracle, delegation_payload_hash, epoch_payload_hash,
    payload_hash, presence_payload_hash, revocation_payload_hash, verify_sig, witness_payload_hash,
};
pub use kernel::{
    admit, advance_clock, causal_anchor_resolved, chain_structural_sigs_and_scope_valid,
    detect_equivocation, epoch_sig_valid, evaluate_intent, has_known_epoch, ingest_epoch,
    is_qualified_witness, list_set_eq, merge_equivocators, merge_revocations, merge_state,
    presence_fresh, presence_key_enrolled, presence_sig_valid, qualified_witness_dids,
    security_sets_eq, valid_chain, valid_epoch_checkpoint, validate_chain, validate_presence,
    validate_witnesses, witness_fresh, witness_in_range, witness_sig_valid,
};
pub use types::{
    Action, Decision, DecisionKind, Delegation, DenyReason, Did, DistanceCm,
    EXPECTED_LEAN_TOOLCHAIN, EpochHeader, FaultEvidence, GoldenVector, GoldenVectorSuite, Hash,
    IntentRequest, NodeState, OracleEntry, PolicyReceipt, ResourceMask, Scope, ScopeEntry, SeqNo,
    Sig, Tier, Timestamp, UserPresenceAttestation, VECTOR_SCHEMA_VERSION, VectorError,
    WitnessReceipt, scope_entry_sub, scope_sub,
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
}
