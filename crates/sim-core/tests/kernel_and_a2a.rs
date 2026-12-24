//! Unit and integration verification for `sim-core`:
//! - Exact 1–13 `DenyReason` precedence mirroring `PolicyKernel.lean`
//! - Causal co-presence DAG anchoring and equivocation quarantine
//! - End-to-end Ed25519 + BLAKE3 + DAG-CBOR wire bundle admission and byte budget
//! - Typed A2A v1.0 `AgentCard` and `JsonRpcIntentFrame` validation
//! - `vectors/vector_schema.json` 1:1 deserialization contract

use std::collections::BTreeMap;

use serde_json::json;
use sim_core::{
    A2A_PROTOCOL_VERSION, A2aError, AgentCard, CapabilityBundle, Cid, CompactCborBundle,
    DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS, DOMAIN_EPOCH,
    DOMAIN_USER_PRESENCE, DaemonKeypair, Decision, DecisionKind, Delegation, DelegationBody,
    DenyReason, Did, EpochHeader, FaultEvidence, GoldenVectorSuite, Hash, IntentRequest,
    JsonRpcIntentFrame, KeyRegistry, ListOracle, MethodCapability, NodeState, NumericBound,
    ParamSchema, PolicyReceipt, ScopeEntry, Sig, SignedDelegation, SignedUserPresenceAttestation,
    SignedWitnessReceipt, Tier, UserPresenceAttestation, UserPresenceBody, WitnessReceipt,
    WitnessReceiptBody, admit, blake3_cid, delegation_payload_hash, epoch_payload_hash,
    evaluate_intent, ingest_epoch, presence_payload_hash, successor_commitment_hash,
    valid_epoch_checkpoint, witness_payload_hash,
};

fn sign_delegation_sym(oracle: &mut ListOracle, mut d: Delegation) -> Delegation {
    let h = delegation_payload_hash(&d);
    d.sig = Sig {
        signer: d.issuer,
        payload_hash: h,
        tag: 1,
    };
    oracle.insert(d.issuer, h);
    d
}

fn sign_witness_sym(oracle: &mut ListOracle, mut w: WitnessReceipt) -> WitnessReceipt {
    let h = witness_payload_hash(&w);
    w.sig = Sig {
        signer: w.witness,
        payload_hash: h,
        tag: 2,
    };
    oracle.insert(w.witness, h);
    w
}

fn sign_epoch_sym(oracle: &mut ListOracle, mut e: EpochHeader) -> EpochHeader {
    let h = epoch_payload_hash(&e);
    e.sig = Sig {
        signer: e.author,
        payload_hash: h,
        tag: 3,
    };
    oracle.insert(e.author, h);
    e
}

fn sign_presence_sym(
    oracle: &mut ListOracle,
    mut a: UserPresenceAttestation,
) -> UserPresenceAttestation {
    let h = presence_payload_hash(&a);
    a.sig = Sig {
        signer: a.authenticator,
        payload_hash: h,
        tag: 4,
    };
    oracle.insert(a.authenticator, h);
    a
}

fn valid_high_fixture() -> (ListOracle, NodeState, IntentRequest) {
    let mut oracle = ListOracle::default();
    let root_epoch = sign_epoch_sym(
        &mut oracle,
        EpochHeader {
            author: 1,
            seq: 0,
            parents: vec![],
            witness_countersigs: vec![],
            timestamp: 90,
            root_hash: Hash::from_u64(500),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let state = NodeState {
        local_clock: 100,
        revoked_cids: vec![],
        revoked_dids: vec![],
        trusted_witnesses: vec![10, 11, 12],
        trusted_authenticators: vec![301, 302],
        known_epochs: vec![root_epoch],
        equivocators: vec![],
        quorum_k: 2,
        max_chain_depth: 5,
        radius_cm: 300,
        max_witness_age_sec: 30,
        max_presence_age_sec: 30,
        active_root_epoch: 2,
        active_manifest_hash: Hash::from_u64(50002),
        active_successor_commitment: successor_commitment_hash(101),
        root_equivocated: false,
        recovery_pending: false,
        recovery_start_epoch: 0,
        recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
        current_checkpoint_epoch: 200,
        last_veto_epoch: None,
        veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
        known_root_manifests: vec![],
    };

    let d1 = sign_delegation_sym(
        &mut oracle,
        Delegation {
            cid: Hash::from_u64(101),
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b1111,
            }],
            not_before: 50,
            expiry: 200,
            parent_cid: None,
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let d2 = sign_delegation_sym(
        &mut oracle,
        Delegation {
            cid: Hash::from_u64(102),
            issuer: 2,
            audience: 3,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b0011,
            }],
            not_before: 60,
            expiry: 180,
            parent_cid: Some(Hash::from_u64(101)),
            sig: Sig {
                signer: 2,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let w1 = sign_witness_sym(
        &mut oracle,
        WitnessReceipt {
            witness: 10,
            subject: 3,
            epoch_hash: Hash::from_u64(500),
            distance_cm: 120,
            timestamp: 95,
            sig: Sig {
                signer: 10,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let w2 = sign_witness_sym(
        &mut oracle,
        WitnessReceipt {
            witness: 11,
            subject: 3,
            epoch_hash: Hash::from_u64(500),
            distance_cm: 250,
            timestamp: 98,
            sig: Sig {
                signer: 11,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let presence = sign_presence_sym(
        &mut oracle,
        UserPresenceAttestation {
            authenticator: 301,
            subject: 3,
            challenge_hash: Hash::from_u64(7777),
            attested_at: 96,
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );

    let req = IntentRequest {
        request_id: 7,
        invoker: 3,
        tier: Tier::High,
        required_scope: vec![ScopeEntry {
            action: 1,
            resource_mask: 0b0001,
        }],
        now: 100,
        chain: vec![d1, d2],
        witnesses: vec![w1, w2],
        causal_anchor: Some(Hash::from_u64(500)),
        intent_challenge_hash: Hash::from_u64(7777),
        presence: Some(presence),
        policy_forbid_flag: false,
        intent_root_epoch: 2,
        manifest_epoch: 2,
    };

    (oracle, state, req)
}

#[test]
fn all_23_deny_reasons_and_canonical_precedence() {
    let (oracle, base_st, base_req) = valid_high_fixture();
    assert_eq!(admit(&oracle, &base_st, &base_req), Decision::Permit);

    // 1. EmptyOrMalformedChain beats CyclicChain, ChainDepthExceeded, etc.
    let mut req = base_req.clone();
    req.chain.clear();
    req.policy_forbid_flag = true;
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::EmptyOrMalformedChain)
    );

    // 2. CyclicChain beats ChainDepthExceeded
    let (mut o2, mut st2, mut req2) = valid_high_fixture();
    st2.max_chain_depth = 1;
    let d1 = sign_delegation_sym(
        &mut o2,
        Delegation {
            cid: Hash::from_u64(101),
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b1111,
            }],
            not_before: 50,
            expiry: 200,
            parent_cid: None,
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    let d2_dup = sign_delegation_sym(
        &mut o2,
        Delegation {
            cid: Hash::from_u64(101), // duplicate cid!
            issuer: 2,
            audience: 3,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b0011,
            }],
            not_before: 60,
            expiry: 180,
            parent_cid: Some(Hash::from_u64(101)),
            sig: Sig {
                signer: 2,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    req2.chain = vec![d1, d2_dup];
    assert_eq!(
        admit(&o2, &st2, &req2),
        Decision::Deny(DenyReason::CyclicChain)
    );

    // 3. ChainDepthExceeded beats InvalidSignature
    let mut st = base_st.clone();
    st.max_chain_depth = 1;
    let empty_oracle = ListOracle::default();
    assert_eq!(
        admit(&empty_oracle, &st, &base_req),
        Decision::Deny(DenyReason::ChainDepthExceeded)
    );

    // 4. InvalidSignature (chain) beats RevokedCid
    let mut st = base_st.clone();
    st.revoked_cids.push(Hash::from_u64(101));
    assert_eq!(
        admit(&empty_oracle, &st, &base_req),
        Decision::Deny(DenyReason::InvalidSignature)
    );

    // 5. RevokedCid beats RevokedIssuer
    let mut st = base_st.clone();
    st.revoked_cids.push(Hash::from_u64(102));
    st.revoked_dids.push(1);
    assert_eq!(
        admit(&oracle, &st, &base_req),
        Decision::Deny(DenyReason::RevokedCid)
    );

    // 6. RevokedIssuer beats EquivocatingActor
    let mut st = base_st.clone();
    st.revoked_dids.push(3);
    st.equivocators.push(2);
    assert_eq!(
        admit(&oracle, &st, &base_req),
        Decision::Deny(DenyReason::RevokedIssuer)
    );

    // 7. EquivocatingActor (chain) beats NotYetValid
    let mut st = base_st.clone();
    st.equivocators.push(2);
    let mut req = base_req.clone();
    req.now = 10;
    assert_eq!(
        admit(&oracle, &st, &req),
        Decision::Deny(DenyReason::EquivocatingActor)
    );

    // 8. NotYetValid beats ExpiredDelegation
    let mut req = base_req.clone();
    req.now = 55; // d2.not_before == 60
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::NotYetValid)
    );

    // 9. ExpiredDelegation beats ScopeEscalation
    let mut req = base_req.clone();
    req.now = 181; // d2.expiry == 180
    req.required_scope = vec![ScopeEntry {
        action: 99,
        resource_mask: 1,
    }];
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::ExpiredDelegation)
    );

    // 10. ScopeEscalation beats MissingCausalAnchor
    let mut req = base_req.clone();
    req.required_scope = vec![ScopeEntry {
        action: 1,
        resource_mask: 0b0100, // not in leaf 0b0011
    }];
    req.causal_anchor = None;
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::ScopeEscalation)
    );

    // 11. MissingCausalAnchor beats witness checks on High and Medium
    let mut req = base_req.clone();
    req.causal_anchor = Some(Hash::from_u64(999_999));
    req.witnesses.clear();
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::MissingCausalAnchor)
    );

    let mut req_med = base_req.clone();
    req_med.tier = Tier::Medium;
    req_med.causal_anchor = None;
    assert_eq!(
        admit(&oracle, &base_st, &req_med),
        Decision::Deny(DenyReason::MissingCausalAnchor)
    );

    // 12a. quorum_k == 0 fails closed before witness signature checks
    let mut st = base_st.clone();
    st.quorum_k = 0;
    let mut req = base_req.clone();
    req.witnesses[0].sig.payload_hash.0[31] ^= 1;
    assert_eq!(
        admit(&oracle, &st, &req),
        Decision::Deny(DenyReason::InsufficientWitnessQuorum)
    );

    // 12b. Witness InvalidSignature beats RevokedWitness
    let mut st = base_st.clone();
    st.revoked_dids.push(11);
    let mut req = base_req.clone();
    req.witnesses[0].sig.payload_hash.0[31] ^= 1;
    assert_eq!(
        admit(&oracle, &st, &req),
        Decision::Deny(DenyReason::InvalidSignature)
    );

    // 12c. RevokedWitness beats Witness EquivocatingActor
    let mut st = base_st.clone();
    st.revoked_dids.push(10);
    st.equivocators.push(11);
    assert_eq!(
        admit(&oracle, &st, &base_req),
        Decision::Deny(DenyReason::RevokedWitness)
    );

    // 12d. Witness EquivocatingActor beats WitnessOutOfRange
    let (mut o3, mut st3, mut req3) = valid_high_fixture();
    st3.equivocators.push(10);
    req3.witnesses[1] = sign_witness_sym(
        &mut o3,
        WitnessReceipt {
            distance_cm: 999,
            ..req3.witnesses[1]
        },
    );
    assert_eq!(
        admit(&o3, &st3, &req3),
        Decision::Deny(DenyReason::EquivocatingActor)
    );

    // 12e. WitnessOutOfRange beats WitnessStale
    let (mut o4, st4, mut req4) = valid_high_fixture();
    req4.witnesses[0] = sign_witness_sym(
        &mut o4,
        WitnessReceipt {
            distance_cm: 301,
            ..req4.witnesses[0]
        },
    );
    req4.witnesses[1] = sign_witness_sym(
        &mut o4,
        WitnessReceipt {
            timestamp: 10,
            ..req4.witnesses[1]
        },
    );
    assert_eq!(
        admit(&o4, &st4, &req4),
        Decision::Deny(DenyReason::WitnessOutOfRange)
    );

    // 12f. WitnessStale beats InsufficientWitnessQuorum
    let (mut o5, st5, mut req5) = valid_high_fixture();
    req5.witnesses = vec![sign_witness_sym(
        &mut o5,
        WitnessReceipt {
            timestamp: 69, // age 31 > max 30
            ..req5.witnesses[0]
        },
    )];
    assert_eq!(
        admit(&o5, &st5, &req5),
        Decision::Deny(DenyReason::WitnessStale)
    );

    // 12g. Duplicate witness DID does not satisfy quorum_k = 2
    let mut req = base_req.clone();
    req.witnesses = vec![base_req.witnesses[0], base_req.witnesses[0]];
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::InsufficientWitnessQuorum)
    );

    // 13a. MissingUserPresence beats PolicyForbid on High
    let mut req = base_req.clone();
    req.presence = None;
    req.policy_forbid_flag = true;
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::MissingUserPresence)
    );

    // 13b. InvalidUserPresence beats StaleUserPresence (wrong challenge, untrusted, uv=false, revoked)
    let (mut o6, st6, mut req6) = valid_high_fixture();
    req6.presence = Some(sign_presence_sym(
        &mut o6,
        UserPresenceAttestation {
            authenticator: 301,
            subject: 3,
            challenge_hash: Hash::from_u64(9999), // mismatch
            attested_at: 10,                      // also stale
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    ));
    assert_eq!(
        admit(&o6, &st6, &req6),
        Decision::Deny(DenyReason::InvalidUserPresence)
    );

    let mut st_rev_auth = base_st.clone();
    st_rev_auth.revoked_dids.push(301);
    assert_eq!(
        admit(&oracle, &st_rev_auth, &base_req),
        Decision::Deny(DenyReason::InvalidUserPresence)
    );

    // 13c. StaleUserPresence beats PolicyForbid on High
    let (mut o7, st7, mut req7) = valid_high_fixture();
    req7.presence = Some(sign_presence_sym(
        &mut o7,
        UserPresenceAttestation {
            authenticator: 301,
            subject: 3,
            challenge_hash: Hash::from_u64(7777),
            attested_at: 69, // age 31 > max 30
            user_verified: true,
            sig: Sig {
                signer: 301,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    ));
    req7.policy_forbid_flag = true;
    assert_eq!(
        admit(&o7, &st7, &req7),
        Decision::Deny(DenyReason::StaleUserPresence)
    );

    // 14a. RootEpochRollback beats RootEquivocation & PolicyForbid
    let mut st_rb = base_st.clone();
    st_rb.root_equivocated = true;
    let mut req_rb = base_req.clone();
    req_rb.manifest_epoch = 1;
    req_rb.policy_forbid_flag = true;
    assert_eq!(
        admit(&oracle, &st_rb, &req_rb),
        Decision::Deny(DenyReason::RootEpochRollback)
    );

    // 14b. StaleRootManifest (manifest ahead) beats RootEquivocation
    let mut req_ahead = base_req.clone();
    req_ahead.manifest_epoch = 3;
    assert_eq!(
        admit(&oracle, &st_rb, &req_ahead),
        Decision::Deny(DenyReason::StaleRootManifest)
    );

    // 14c. RootEquivocation beats RecoveryPending on High
    let mut st_eq = base_st.clone();
    st_eq.root_equivocated = true;
    st_eq.recovery_pending = true;
    st_eq.recovery_start_epoch = 180;
    assert_eq!(
        admit(&oracle, &st_eq, &base_req),
        Decision::Deny(DenyReason::RootEquivocation)
    );

    // 14d. RecoveryPending beats StaleRootManifest (intent_root_epoch) on High
    let mut st_rec = base_st.clone();
    st_rec.recovery_pending = true;
    st_rec.recovery_start_epoch = 180;
    let mut req_old_root = base_req.clone();
    req_old_root.intent_root_epoch = 1;
    assert_eq!(
        admit(&oracle, &st_rec, &req_old_root),
        Decision::Deny(DenyReason::RecoveryPending)
    );

    // 14e. StaleRootManifest (old intent_root_epoch on High) vs grandfathering on Low/Medium
    assert_eq!(
        admit(&oracle, &base_st, &req_old_root),
        Decision::Deny(DenyReason::StaleRootManifest)
    );
    let mut req_med_gf = req_old_root.clone();
    req_med_gf.tier = Tier::Medium;
    assert_eq!(admit(&oracle, &base_st, &req_med_gf), Decision::Permit);

    // 15. PolicyForbid on High (with valid presence) and Low (ignoring missing presence)
    let mut req = base_req.clone();
    req.policy_forbid_flag = true;
    assert_eq!(
        admit(&oracle, &base_st, &req),
        Decision::Deny(DenyReason::PolicyForbid)
    );

    let mut req_low = base_req.clone();
    req_low.tier = Tier::Low;
    req_low.causal_anchor = None;
    req_low.witnesses.clear();
    req_low.presence = None;
    assert_eq!(admit(&oracle, &base_st, &req_low), Decision::Permit);
    req_low.policy_forbid_flag = true;
    assert_eq!(
        admit(&oracle, &base_st, &req_low),
        Decision::Deny(DenyReason::PolicyForbid)
    );
}

#[test]
fn causal_dag_anchoring_and_equivocation_quarantine() {
    let (mut oracle, state, _req) = valid_high_fixture();

    // Unwitnessed epoch at seq > 0 MUST be rejected (Theorem 6).
    let unwitnessed = sign_epoch_sym(
        &mut oracle,
        EpochHeader {
            author: 1,
            seq: 1,
            parents: vec![Hash::from_u64(500)],
            witness_countersigs: vec![],
            timestamp: 100,
            root_hash: Hash::from_u64(501),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    assert!(!valid_epoch_checkpoint(&oracle, &state, &unwitnessed));

    // Witnessed epoch with resolved parent MUST be accepted.
    let counter_wit = sign_witness_sym(
        &mut oracle,
        WitnessReceipt {
            witness: 10,
            subject: 1,
            epoch_hash: Hash::from_u64(501),
            distance_cm: 100,
            timestamp: 99,
            sig: Sig {
                signer: 10,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    let valid_ep1 = sign_epoch_sym(
        &mut oracle,
        EpochHeader {
            author: 1,
            seq: 1,
            parents: vec![Hash::from_u64(500)],
            witness_countersigs: vec![counter_wit],
            timestamp: 100,
            root_hash: Hash::from_u64(501),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    assert!(valid_epoch_checkpoint(&oracle, &state, &valid_ep1));
    let (state1, ev1) = ingest_epoch(&oracle, &state, &valid_ep1);
    assert!(ev1.is_none());
    assert_eq!(state1.known_epochs.len(), 2);

    // Conflicting signed epoch for same (author=1, seq=1) with distinct root_hash -> FaultEvidence!
    let conflicting_ep1 = sign_epoch_sym(
        &mut oracle,
        EpochHeader {
            author: 1,
            seq: 1,
            parents: vec![Hash::from_u64(500)],
            witness_countersigs: vec![],
            timestamp: 101,
            root_hash: Hash::from_u64(999),
            sig: Sig {
                signer: 1,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    let (state2, ev2) = ingest_epoch(&oracle, &state1, &conflicting_ep1);
    assert_eq!(
        ev2,
        Some(FaultEvidence {
            actor: 1,
            seq: 1,
            root_hash1: Hash::from_u64(501),
            root_hash2: Hash::from_u64(999),
        })
    );
    assert!(state2.equivocators.contains(&1));
}

#[test]
fn real_crypto_wire_bundle_admission_and_byte_budget() {
    let kp_root = DaemonKeypair::from_u64_seed(1, 42);
    let kp_mid = DaemonKeypair::from_u64_seed(2, 42);
    let kp_w1 = DaemonKeypair::from_u64_seed(10, 42);
    let kp_w2 = DaemonKeypair::from_u64_seed(11, 42);
    let kp_auth = DaemonKeypair::from_u64_seed(301, 42);

    let mut registry = KeyRegistry::new();
    registry.register_keypair(&kp_root);
    registry.register_keypair(&kp_mid);
    registry.register_keypair(&kp_w1);
    registry.register_keypair(&kp_w2);
    registry.register_keypair(&kp_auth);

    let d1 = SignedDelegation::sign(
        &kp_root,
        DelegationBody {
            issuer: 1,
            audience: 2,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b1111,
            }],
            not_before: 10,
            expiry: 500,
            parent_cid: None,
        },
    )
    .expect("sign d1");

    let d2 = SignedDelegation::sign(
        &kp_mid,
        DelegationBody {
            issuer: 2,
            audience: 3,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 0b0011,
            }],
            not_before: 20,
            expiry: 400,
            parent_cid: Some(d1.cid),
        },
    )
    .expect("sign d2");

    let epoch_cid: Cid = blake3_cid(DOMAIN_EPOCH, b"genesis-epoch-root");
    let w1 = SignedWitnessReceipt::sign(
        &kp_w1,
        WitnessReceiptBody {
            witness: 10,
            subject: 3,
            epoch_cid,
            distance_cm: 95,
            timestamp: 99,
        },
    )
    .expect("sign w1");
    let w2 = SignedWitnessReceipt::sign(
        &kp_w2,
        WitnessReceiptBody {
            witness: 11,
            subject: 3,
            epoch_cid,
            distance_cm: 140,
            timestamp: 100,
        },
    )
    .expect("sign w2");

    let challenge_cid: Cid = blake3_cid(DOMAIN_USER_PRESENCE, b"intent-challenge-99");
    let presence = SignedUserPresenceAttestation::sign(
        &kp_auth,
        UserPresenceBody {
            authenticator: 301,
            subject: 3,
            challenge_cid,
            attested_at: 98,
            user_verified: true,
        },
    )
    .expect("sign user presence");

    let bundle_no_presence = CapabilityBundle {
        chain: vec![d1.clone(), d2.clone()],
        witnesses: vec![w1.clone(), w2.clone()],
        history_merkle_root: Some(epoch_cid),
        presence: None,
    };
    let compact_no_presence =
        CompactCborBundle::from_bundle_with_registry(&bundle_no_presence, &registry)
            .expect("compact without presence");
    let compact_no_presence_bytes = compact_no_presence
        .encode_compact_cbor()
        .expect("encode compact without presence");
    assert!(
        compact_no_presence_bytes.len() <= 452,
        "warm CompactCborBundle without presence exceeded 452 B: {} B",
        compact_no_presence_bytes.len()
    );

    let bundle = CapabilityBundle {
        chain: vec![d1, d2],
        witnesses: vec![w1, w2],
        history_merkle_root: Some(epoch_cid),
        presence: Some(presence),
    };

    let cbor = bundle.encode_dag_cbor().expect("encode bundle");
    // Wire-budget target: self-contained binary DAG-CBOR depth-2 invocation + 2 witness receipts + presence < 1,500 bytes.
    assert!(
        cbor.len() < 1500,
        "depth-2 + 2-witness + presence DAG-CBOR bundle exceeded 1500 bytes: {} bytes",
        cbor.len()
    );

    let compact_with_presence = CompactCborBundle::from_bundle_with_registry(&bundle, &registry)
        .expect("compact with presence");
    let compact_with_presence_bytes = compact_with_presence
        .encode_compact_cbor()
        .expect("encode compact with presence");
    let decoded_compact = CompactCborBundle::decode_compact_cbor(&compact_with_presence_bytes)
        .expect("decode compact with presence");
    let expanded_compact = decoded_compact
        .verify_with_registry(&registry)
        .expect("verify compact with presence");
    assert_eq!(expanded_compact, bundle);
    println!(
        "warm CompactCborBundle bytes: without_presence={} B, with_signed_presence={} B, full_dag_cbor_with_presence={} B",
        compact_no_presence_bytes.len(),
        compact_with_presence_bytes.len(),
        cbor.len()
    );

    let decoded = CapabilityBundle::decode_dag_cbor(&cbor).expect("decode bundle");
    decoded.verify_all(&registry).expect("crypto verify all");

    let (sym_chain, sym_witnesses, sym_presence, oracle) =
        decoded.verify_to_symbolic_with_presence(&registry);
    let anchor_hash: Hash = Hash::from(epoch_cid);
    let state = NodeState {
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
        max_chain_depth: 10,
        radius_cm: 300,
        max_witness_age_sec: 30,
        max_presence_age_sec: 30,
        active_root_epoch: 2,
        active_manifest_hash: Hash::from_u64(50002),
        active_successor_commitment: successor_commitment_hash(101),
        root_equivocated: false,
        recovery_pending: false,
        recovery_start_epoch: 0,
        recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
        current_checkpoint_epoch: 200,
        last_veto_epoch: None,
        veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
        known_root_manifests: vec![],
    };

    let req = IntentRequest {
        request_id: 99,
        invoker: 3,
        tier: Tier::High,
        required_scope: vec![ScopeEntry {
            action: 1,
            resource_mask: 0b0001,
        }],
        now: 100,
        chain: sym_chain,
        witnesses: sym_witnesses,
        causal_anchor: Some(anchor_hash),
        intent_challenge_hash: Hash::from(challenge_cid),
        presence: sym_presence,
        policy_forbid_flag: false,
        intent_root_epoch: 2,
        manifest_epoch: 2,
    };

    let receipt = evaluate_intent(&oracle, &state, &req);
    assert_eq!(receipt.decision, DecisionKind::Permit);
    assert_eq!(receipt.deny_reason, None);
    assert_eq!(receipt.verified_witness_count, 2);
}

#[test]
fn a2a_agent_card_and_jsonrpc_frame_validation() {
    let kp = DaemonKeypair::from_u64_seed(42, 777);
    let card = AgentCard::from_keypair(
        &kp,
        vec![
            MethodCapability {
                method: "vehicle.unlock".to_owned(),
                required_tier: Tier::High,
                param_schema_id: "schema.vehicle.unlock.v1".to_owned(),
            },
            MethodCapability {
                method: "home.lights.status".to_owned(),
                required_tier: Tier::Low,
                param_schema_id: "schema.home.status.v1".to_owned(),
            },
        ],
    )
    .expect("valid agent card");
    assert_eq!(card.protocol_version, A2A_PROTOCOL_VERSION);
    assert!(card.verifying_key().is_ok());

    let mut bounds = BTreeMap::new();
    bounds.insert("doorId".to_owned(), NumericBound { min: 0.0, max: 4.0 });
    let schema = ParamSchema {
        schema_id: "schema.vehicle.unlock.v1".to_owned(),
        required_keys: vec!["doorId".to_owned()],
        numeric_bounds: bounds,
        allow_additional_properties: false,
    };

    let del = SignedDelegation::sign(
        &kp,
        DelegationBody {
            issuer: 42,
            audience: 7,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: 1,
            }],
            not_before: 0,
            expiry: 1000,
            parent_cid: None,
        },
    )
    .expect("sign");

    let frame = JsonRpcIntentFrame::new_with_signed_chain(
        10,
        "vehicle.unlock",
        json!({ "doorId": 1 }),
        &[del],
        vec![],
        Some(Hash::from_u64(12345)),
        Some(PolicyReceipt {
            request_id: 10,
            decision: DecisionKind::Permit,
            deny_reason: None,
            evaluated_at: 100,
            verified_witness_count: 2,
            chain_depth: 1,
            causal_anchored: true,
        }),
    )
    .expect("build frame");

    let cap = frame
        .validate_against_card(&card, Some(&schema))
        .expect("valid frame");
    assert_eq!(cap.required_tier, Tier::High);
    assert_eq!(frame.decode_signed_chain().expect("decode chain").len(), 1);
    assert!(frame.encoded_json_len().expect("json len") > 0);

    // Out-of-bounds parameter MUST be rejected.
    let mut oob = frame.clone();
    oob.params = json!({ "doorId": 99 });
    assert!(matches!(
        oob.validate_against_card(&card, Some(&schema)),
        Err(A2aError::ParamOutOfBounds { .. })
    ));

    // Missing history_merkle_root on High tier MUST be rejected.
    let mut no_anchor = frame.clone();
    no_anchor.history_merkle_root = None;
    assert!(matches!(
        no_anchor.validate_against_card(&card, Some(&schema)),
        Err(A2aError::MissingHistoryMerkleRoot(Tier::High, _))
    ));

    // Unadvertised method MUST be rejected.
    let mut bad_method = frame;
    bad_method.method = "vehicle.ignite".to_owned();
    assert!(matches!(
        bad_method.validate_against_card(&card, None),
        Err(A2aError::UnadvertisedMethod(_))
    ));
}

#[test]
fn golden_vector_suite_schema_deserialization_and_evaluation() {
    let (oracle, state, req) = valid_high_fixture();
    let expected_receipt = evaluate_intent(&oracle, &state, &req);
    let suite_json = serde_json::to_string_pretty(&json!({
        "schemaVersion": "4.0.0",
        "leanToolchain": "leanprover/lean4:v4.36.0",
        "seed": 20261214u64,
        "vectorCount": 1,
        "vectors": [
            {
                "id": "boundary-high-permit-001",
                "category": "boundary",
                "description": "Depth-2 attenuated chain with 2-of-3 trusted witnesses",
                "validSignatures": oracle.valid_sigs,
                "state": state,
                "request": req,
                "expectedDecision": "Permit",
                "expectedDenyReason": null,
                "expectedReceipt": expected_receipt
            }
        ]
    }))
    .expect("serialize suite");

    let suite = GoldenVectorSuite::from_json_str(&suite_json).expect("parse suite");
    assert_eq!(suite.vector_count, 1);
    let v = &suite.vectors[0];
    let actual = v.evaluate();
    assert_eq!(actual, v.expected_receipt);
    assert_eq!(actual.decision, v.expected_decision);
    assert_eq!(actual.deny_reason, v.expected_deny_reason);

    // Ensure every DenyReason canonical string round-trips cleanly through JSON.
    for reason in DenyReason::ALL {
        let serialized = serde_json::to_string(&reason).expect("serialize reason");
        assert_eq!(serialized, format!("\"{}\"", reason.as_str()));
        let parsed: DenyReason = serde_json::from_str(&serialized).expect("deserialize reason");
        assert_eq!(parsed, reason);
    }

    // Verify Did alias type stays usable in JSON.
    let did: Did = 42;
    assert_eq!(serde_json::to_string(&did).expect("did json"), "42");
}
