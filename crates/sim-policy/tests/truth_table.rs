//! Exhaustive Cedar 4.15 boundary & decision-table equivalence verification (`tests/truth_table.rs`).
//!
//! Verifies 100% decision & canonical `DenyReason` parity between `policies/daemon.cedar`
//! (with raw numeric inequalities + user-presence freshness) and `sim-core`'s `PolicyKernel` mirror:
//! 1. Exhaustive Cartesian truth table across tier, chain validity/depth/window, revocations,
//!    equivocators, causal anchor, witness quorum/distance/freshness, user-presence states,
//!    and policy forbid flag.
//! 2. Exact boundary numeric combinations (depth == maxDepth vs +1, now == notBefore/expiry vs +/-1,
//!    distance == radius vs +1, age == maxAge vs +1 & future skew, localClock - attestedAt == maxAge vs +1).
//! 3. All 23 canonical `DenyReason`s + all >= 620 Lean 4 golden vectors (`vectors/lean_golden_vectors.json`).

use std::collections::BTreeSet;
use std::path::Path;

use sim_core::{
    DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS, DecisionKind, Delegation,
    DenyReason, EpochHeader, GoldenVectorSuite, Hash, IntentRequest, ListOracle, NodeState,
    ScopeEntry, Sig, Tier, UserPresenceAttestation, WitnessReceipt, delegation_payload_hash,
    epoch_payload_hash, evaluate_intent, presence_payload_hash, successor_commitment_hash,
    witness_payload_hash,
};
use sim_policy::{PolicyEngine, PolicySummary, summarize_intent};

#[derive(Debug, Clone, Copy)]
enum PresenceMode {
    Valid,
    Missing,
    InvalidChallenge,
    InvalidUv,
    UntrustedAuth,
    Stale,
    FutureSkew,
}

fn sign_del(oracle: &mut ListOracle, mut d: Delegation) -> Delegation {
    let h = delegation_payload_hash(&d);
    d.sig = Sig {
        signer: d.issuer,
        payload_hash: h,
        tag: 1,
    };
    oracle.insert(d.issuer, h);
    d
}

fn sign_wit(oracle: &mut ListOracle, mut w: WitnessReceipt) -> WitnessReceipt {
    let h = witness_payload_hash(&w);
    w.sig = Sig {
        signer: w.witness,
        payload_hash: h,
        tag: 2,
    };
    oracle.insert(w.witness, h);
    w
}

fn sign_ep(oracle: &mut ListOracle, mut e: EpochHeader) -> EpochHeader {
    let h = epoch_payload_hash(&e);
    e.sig = Sig {
        signer: e.author,
        payload_hash: h,
        tag: 3,
    };
    oracle.insert(e.author, h);
    e
}

fn sign_pres(oracle: &mut ListOracle, mut a: UserPresenceAttestation) -> UserPresenceAttestation {
    let h = presence_payload_hash(&a);
    a.sig = Sig {
        signer: a.authenticator,
        payload_hash: h,
        tag: 4,
    };
    oracle.insert(a.authenticator, h);
    a
}

#[allow(clippy::too_many_arguments)]
fn build_concrete_case(
    request_id: u64,
    tier: Tier,
    chain_valid: bool,
    revoked: bool,
    has_equivocator: bool,
    causal_anchored: bool,
    quorum_k: u64,
    witness_count: usize,
    witness_in_range: bool,
    witness_fresh: bool,
    presence_mode: PresenceMode,
    policy_forbid_flag: bool,
) -> (ListOracle, NodeState, IntentRequest) {
    let mut oracle = ListOracle::default();
    let anchor_hash = Hash::from_u64(5000);
    let challenge_hash = Hash::from_u64(7777);
    let known_epoch = sign_ep(
        &mut oracle,
        EpochHeader {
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
        },
    );

    let trusted_witnesses = vec![10, 11, 12];
    let state = NodeState {
        local_clock: 100,
        revoked_cids: vec![],
        revoked_dids: if revoked { vec![2] } else { vec![] },
        trusted_witnesses,
        trusted_authenticators: vec![301, 302],
        known_epochs: vec![known_epoch],
        equivocators: if has_equivocator { vec![1] } else { vec![] },
        quorum_k,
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

    let chain = if chain_valid {
        let d1 = sign_del(
            &mut oracle,
            Delegation {
                cid: Hash::from_u64(101),
                issuer: 1,
                audience: 2,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0b1111,
                }],
                not_before: 10,
                expiry: 200,
                parent_cid: None,
                sig: Sig {
                    signer: 1,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        );
        let d2 = sign_del(
            &mut oracle,
            Delegation {
                cid: Hash::from_u64(102),
                issuer: 2,
                audience: 3,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0b0011,
                }],
                not_before: 20,
                expiry: 180,
                parent_cid: Some(Hash::from_u64(101)),
                sig: Sig {
                    signer: 2,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        );
        vec![d1, d2]
    } else {
        vec![]
    };

    let mut witnesses = Vec::with_capacity(witness_count);
    for idx in 0..witness_count {
        let witness_did = 10 + idx as u64;
        let distance_cm = if !witness_in_range && idx == 0 {
            350
        } else {
            100
        };
        let timestamp = if !witness_fresh && idx == 0 { 50 } else { 95 };
        let w = sign_wit(
            &mut oracle,
            WitnessReceipt {
                witness: witness_did,
                subject: 3,
                epoch_hash: anchor_hash,
                distance_cm,
                timestamp,
                sig: Sig {
                    signer: witness_did,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        );
        witnesses.push(w);
    }

    let presence = match presence_mode {
        PresenceMode::Missing => None,
        PresenceMode::Valid => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 301,
                subject: 3,
                challenge_hash,
                attested_at: 90,
                user_verified: true,
                sig: Sig {
                    signer: 301,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
        PresenceMode::InvalidChallenge => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 301,
                subject: 3,
                challenge_hash: Hash::from_u64(7778),
                attested_at: 90,
                user_verified: true,
                sig: Sig {
                    signer: 301,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
        PresenceMode::InvalidUv => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 301,
                subject: 3,
                challenge_hash,
                attested_at: 90,
                user_verified: false,
                sig: Sig {
                    signer: 301,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
        PresenceMode::UntrustedAuth => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 399,
                subject: 3,
                challenge_hash,
                attested_at: 90,
                user_verified: true,
                sig: Sig {
                    signer: 399,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
        PresenceMode::Stale => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 301,
                subject: 3,
                challenge_hash,
                attested_at: 69,
                user_verified: true,
                sig: Sig {
                    signer: 301,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
        PresenceMode::FutureSkew => Some(sign_pres(
            &mut oracle,
            UserPresenceAttestation {
                authenticator: 301,
                subject: 3,
                challenge_hash,
                attested_at: 101,
                user_verified: true,
                sig: Sig {
                    signer: 301,
                    payload_hash: Hash::ZERO,
                    tag: 0,
                },
            },
        )),
    };

    let req = IntentRequest {
        request_id,
        invoker: 3,
        tier,
        required_scope: vec![ScopeEntry {
            action: 1,
            resource_mask: 0b0001,
        }],
        now: 100,
        chain,
        witnesses,
        causal_anchor: if causal_anchored {
            Some(anchor_hash)
        } else {
            None
        },
        intent_challenge_hash: challenge_hash,
        presence,
        policy_forbid_flag,
        intent_root_epoch: 2,
        manifest_epoch: 2,
    };

    (oracle, state, req)
}

#[test]
fn exhaustive_cartesian_truth_table_cedar_matches_sim_core() {
    let engine = PolicyEngine::default_embedded()
        .expect("daemon.cedarschema and daemon.cedar must validate strictly");

    let tiers = [Tier::Low, Tier::Medium, Tier::High];
    let bools = [false, true];
    let quorum_pairs: [(u64, usize); 4] = [(0, 2), (2, 1), (2, 2), (2, 3)];
    let presence_modes = [
        PresenceMode::Valid,
        PresenceMode::Missing,
        PresenceMode::InvalidChallenge,
        PresenceMode::InvalidUv,
        PresenceMode::UntrustedAuth,
        PresenceMode::Stale,
        PresenceMode::FutureSkew,
    ];

    let mut total_cases = 0usize;
    let mut permit_cases = 0usize;
    let mut deny_cases = 0usize;

    for tier in tiers {
        for chain_valid in bools {
            for revoked in bools {
                for has_equivocator in bools {
                    for causal_anchored in bools {
                        for &(quorum_k, witness_count) in &quorum_pairs {
                            for witness_in_range in bools {
                                for witness_fresh in bools {
                                    for presence_mode in presence_modes {
                                        for policy_forbid_flag in bools {
                                            total_cases += 1;
                                            let (oracle, state, req) = build_concrete_case(
                                                total_cases as u64,
                                                tier,
                                                chain_valid,
                                                revoked,
                                                has_equivocator,
                                                causal_anchored,
                                                quorum_k,
                                                witness_count,
                                                witness_in_range,
                                                witness_fresh,
                                                presence_mode,
                                                policy_forbid_flag,
                                            );

                                            let kernel_receipt =
                                                evaluate_intent(&oracle, &state, &req);
                                            let summary =
                                                summarize_intent(&oracle, &state, &req, 1);
                                            let cedar_receipt = engine
                                                .evaluate(&summary)
                                                .expect("Cedar evaluation must not error");

                                            assert!(
                                                cedar_receipt.diagnostics.is_empty(),
                                                "unexpected Cedar runtime errors on case #{total_cases}: {:?}",
                                                cedar_receipt.diagnostics
                                            );
                                            assert_eq!(
                                                cedar_receipt.receipt, kernel_receipt,
                                                "full PolicyReceipt mismatch on case #{total_cases} \
                                                (tier={tier:?}, chain_valid={chain_valid}, revoked={revoked}, \
                                                eq={has_equivocator}, anchor={causal_anchored}, k={quorum_k}, \
                                                w={witness_count}, range={witness_in_range}, fresh={witness_fresh}, \
                                                pres={presence_mode:?}, forbid={policy_forbid_flag})"
                                            );

                                            let abstract_summary = PolicySummary {
                                                kernel_deny_reason: None,
                                                ..summary
                                            };
                                            let abstract_receipt = engine
                                                .evaluate(&abstract_summary)
                                                .expect("abstract Cedar evaluation must not error");
                                            assert_eq!(
                                                abstract_receipt.receipt.decision,
                                                kernel_receipt.decision,
                                                "abstract Cedar Allow/Deny mismatch on case #{total_cases}"
                                            );
                                            if kernel_receipt.decision == DecisionKind::Permit {
                                                permit_cases += 1;
                                                assert_eq!(
                                                    abstract_receipt.receipt.deny_reason,
                                                    None
                                                );
                                            } else {
                                                deny_cases += 1;
                                                assert!(
                                                    abstract_receipt.receipt.deny_reason.is_some(),
                                                    "denied abstract Cedar receipt must carry a canonical DenyReason"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assert_eq!(total_cases, 3 * 2 * 2 * 2 * 2 * 4 * 2 * 2 * 7 * 2);
    assert!(permit_cases > 0);
    assert!(deny_cases > 0);
}

#[test]
fn numeric_boundary_combinations_cedar_matches_sim_core() {
    let engine = PolicyEngine::default_embedded().expect("engine");
    let (base_oracle, base_st, base_req) = build_concrete_case(
        1,
        Tier::High,
        true,
        false,
        false,
        true,
        2,
        2,
        true,
        true,
        PresenceMode::Valid,
        false,
    );

    let check_parity = |oracle: &ListOracle, st: &NodeState, req: &IntentRequest, label: &str| {
        let k = evaluate_intent(oracle, st, req);
        let c = engine
            .evaluate_intent(oracle, st, req, 1)
            .expect("cedar eval");
        assert!(
            c.diagnostics.is_empty(),
            "{label}: diagnostics={:?}",
            c.diagnostics
        );
        assert_eq!(c.receipt, k, "{label}: Cedar vs sim-core mismatch");
    };

    // Chain depth boundaries: max_chain_depth in {0, 1, 2, 3} for depth-2 chain
    for max_d in [0u64, 1, 2, 3] {
        let mut st = base_st.clone();
        st.max_chain_depth = max_d;
        check_parity(&base_oracle, &st, &base_req, &format!("max_depth={max_d}"));
    }

    // Temporal validity window boundaries around [not_before=20, expiry=180]
    for now in [19u64, 20, 100, 180, 181] {
        let (mut o, mut st, mut r) = build_concrete_case(
            now,
            Tier::High,
            true,
            false,
            false,
            true,
            2,
            2,
            true,
            true,
            PresenceMode::Valid,
            false,
        );
        r.now = now;
        st.local_clock = now;
        for w in &mut r.witnesses {
            w.timestamp = now;
            *w = sign_wit(&mut o, *w);
        }
        if let Some(p) = r.presence.as_mut() {
            p.attested_at = now;
            *p = sign_pres(&mut o, *p);
        }
        check_parity(&o, &st, &r, &format!("window_now={now}"));
    }

    // Distance boundaries around radius_cm = 300: {0, 299, 300, 301}
    for dist in [0u64, 299, 300, 301] {
        let (mut o, st, mut r) = build_concrete_case(
            dist,
            Tier::High,
            true,
            false,
            false,
            true,
            2,
            2,
            true,
            true,
            PresenceMode::Valid,
            false,
        );
        r.witnesses[1].distance_cm = dist;
        r.witnesses[1] = sign_wit(&mut o, r.witnesses[1]);
        check_parity(&o, &st, &r, &format!("witness_dist={dist}"));
    }

    // Witness freshness boundaries around now=100, max_witness_age_sec=30: {69, 70, 100, 101}
    for w_ts in [69u64, 70, 100, 101] {
        let (mut o, st, mut r) = build_concrete_case(
            w_ts,
            Tier::High,
            true,
            false,
            false,
            true,
            2,
            2,
            true,
            true,
            PresenceMode::Valid,
            false,
        );
        r.witnesses[1].timestamp = w_ts;
        r.witnesses[1] = sign_wit(&mut o, r.witnesses[1]);
        check_parity(&o, &st, &r, &format!("witness_ts={w_ts}"));
    }

    // User-presence freshness boundaries around local_clock=100, max_presence_age_sec=30: {69, 70, 100, 101}
    // AND independent local_clock != req.now cases!
    for (clock, att_ts, max_age) in [
        (100u64, 69u64, 30u64),
        (100, 70, 30),
        (100, 100, 30),
        (100, 101, 30),
        (100, 100, 0),
        (100, 99, 0),
        (150, 120, 30),
        (150, 119, 30),
        (95, 96, 30),
    ] {
        let (mut o, mut st, mut r) = build_concrete_case(
            clock + att_ts,
            Tier::High,
            true,
            false,
            false,
            true,
            2,
            2,
            true,
            true,
            PresenceMode::Valid,
            false,
        );
        st.local_clock = clock;
        st.max_presence_age_sec = max_age;
        if let Some(p) = r.presence.as_mut() {
            p.attested_at = att_ts;
            *p = sign_pres(&mut o, *p);
        }
        check_parity(
            &o,
            &st,
            &r,
            &format!("presence_clock={clock}_att={att_ts}_max={max_age}"),
        );
    }
}

#[test]
fn all_23_deny_reasons_exact_cedar_parity() {
    let engine = PolicyEngine::default_embedded().expect("engine");
    let (base_oracle, base_st, base_req) = build_concrete_case(
        1,
        Tier::High,
        true,
        false,
        false,
        true,
        2,
        2,
        true,
        true,
        PresenceMode::Valid,
        false,
    );

    let check_reason =
        |oracle: &ListOracle, st: &NodeState, req: &IntentRequest, expected: DenyReason| {
            let k = evaluate_intent(oracle, st, req);
            let c = engine
                .evaluate_intent(oracle, st, req, 1)
                .expect("cedar eval");
            assert_eq!(k.decision, DecisionKind::Deny);
            assert_eq!(k.deny_reason, Some(expected));
            assert_eq!(c.receipt, k);
            assert!(c.diagnostics.is_empty());
        };

    // 1. EmptyOrMalformedChain
    let mut r = base_req.clone();
    r.chain.clear();
    check_reason(
        &base_oracle,
        &base_st,
        &r,
        DenyReason::EmptyOrMalformedChain,
    );

    // 2. CyclicChain
    let (mut o, st, mut r) = build_concrete_case(
        2,
        Tier::High,
        true,
        false,
        false,
        true,
        2,
        2,
        true,
        true,
        PresenceMode::Valid,
        false,
    );
    r.chain[1].cid = r.chain[0].cid;
    r.chain[1] = sign_del(&mut o, r.chain[1].clone());
    check_reason(&o, &st, &r, DenyReason::CyclicChain);

    // 3. ChainDepthExceeded
    let mut st = base_st.clone();
    st.max_chain_depth = 1;
    check_reason(&base_oracle, &st, &base_req, DenyReason::ChainDepthExceeded);

    // 4. InvalidSignature (chain)
    let empty_o = ListOracle::default();
    check_reason(&empty_o, &base_st, &base_req, DenyReason::InvalidSignature);

    // 5. RevokedCid
    let mut st = base_st.clone();
    st.revoked_cids.push(Hash::from_u64(101));
    check_reason(&base_oracle, &st, &base_req, DenyReason::RevokedCid);

    // 6. RevokedIssuer
    let mut st = base_st.clone();
    st.revoked_dids.push(2);
    check_reason(&base_oracle, &st, &base_req, DenyReason::RevokedIssuer);

    // 7. EquivocatingActor (chain)
    let mut st = base_st.clone();
    st.equivocators.push(1);
    check_reason(&base_oracle, &st, &base_req, DenyReason::EquivocatingActor);

    // 8. NotYetValid
    let mut r = base_req.clone();
    r.now = 15;
    check_reason(&base_oracle, &base_st, &r, DenyReason::NotYetValid);

    // 9. ExpiredDelegation
    let mut r = base_req.clone();
    r.now = 181;
    check_reason(&base_oracle, &base_st, &r, DenyReason::ExpiredDelegation);

    // 10. ScopeEscalation
    let mut r = base_req.clone();
    r.required_scope = vec![ScopeEntry {
        action: 1,
        resource_mask: 0b1000,
    }];
    check_reason(&base_oracle, &base_st, &r, DenyReason::ScopeEscalation);

    // 11. MissingCausalAnchor
    let mut r = base_req.clone();
    r.causal_anchor = None;
    check_reason(&base_oracle, &base_st, &r, DenyReason::MissingCausalAnchor);

    // 12a. InsufficientWitnessQuorum (quorumK == 0)
    let mut st = base_st.clone();
    st.quorum_k = 0;
    check_reason(
        &base_oracle,
        &st,
        &base_req,
        DenyReason::InsufficientWitnessQuorum,
    );

    // 12b. InvalidSignature (witness, even with 2 other good witnesses!)
    let (mut o, st, mut r) = build_concrete_case(
        12,
        Tier::High,
        true,
        false,
        false,
        true,
        2,
        3,
        true,
        true,
        PresenceMode::Valid,
        false,
    );
    r.witnesses[2].sig.payload_hash.0[31] ^= 1;
    check_reason(&o, &st, &r, DenyReason::InvalidSignature);

    // 12c. RevokedWitness
    let mut st = base_st.clone();
    st.revoked_dids.push(10);
    check_reason(&base_oracle, &st, &base_req, DenyReason::RevokedWitness);

    // 12d. EquivocatingActor (witness)
    let mut st = base_st.clone();
    st.equivocators.push(11);
    check_reason(&base_oracle, &st, &base_req, DenyReason::EquivocatingActor);

    // 12e. WitnessOutOfRange
    r.witnesses[2] = sign_wit(
        &mut o,
        WitnessReceipt {
            witness: 12,
            subject: 3,
            epoch_hash: Hash::from_u64(5000),
            distance_cm: 999,
            timestamp: 95,
            sig: Sig {
                signer: 12,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    check_reason(&o, &base_st, &r, DenyReason::WitnessOutOfRange);

    // 12f. WitnessStale
    r.witnesses[2] = sign_wit(
        &mut o,
        WitnessReceipt {
            witness: 12,
            subject: 3,
            epoch_hash: Hash::from_u64(5000),
            distance_cm: 100,
            timestamp: 10,
            sig: Sig {
                signer: 12,
                payload_hash: Hash::ZERO,
                tag: 0,
            },
        },
    );
    check_reason(&o, &base_st, &r, DenyReason::WitnessStale);

    // 12g. InsufficientWitnessQuorum (< k distinct witnesses)
    let mut r = base_req.clone();
    r.witnesses.truncate(1);
    check_reason(
        &base_oracle,
        &base_st,
        &r,
        DenyReason::InsufficientWitnessQuorum,
    );

    // 13a. MissingUserPresence
    let mut r = base_req.clone();
    r.presence = None;
    check_reason(&base_oracle, &base_st, &r, DenyReason::MissingUserPresence);

    // 13b. InvalidUserPresence
    let mut st = base_st.clone();
    st.revoked_dids.push(301);
    check_reason(
        &base_oracle,
        &st,
        &base_req,
        DenyReason::InvalidUserPresence,
    );

    // 13c. StaleUserPresence
    let (o_stale, st_stale, r_stale) = build_concrete_case(
        13,
        Tier::High,
        true,
        false,
        false,
        true,
        2,
        2,
        true,
        true,
        PresenceMode::Stale,
        false,
    );
    check_reason(&o_stale, &st_stale, &r_stale, DenyReason::StaleUserPresence);

    // 14a. RootEpochRollback
    let mut r_rb = base_req.clone();
    r_rb.manifest_epoch = 1;
    check_reason(&base_oracle, &base_st, &r_rb, DenyReason::RootEpochRollback);

    // 14b. StaleRootManifest (manifest ahead)
    let mut r_ahead = base_req.clone();
    r_ahead.manifest_epoch = 3;
    check_reason(
        &base_oracle,
        &base_st,
        &r_ahead,
        DenyReason::StaleRootManifest,
    );

    // 14c. RootEquivocation (High)
    let mut st_req = base_st.clone();
    st_req.root_equivocated = true;
    check_reason(
        &base_oracle,
        &st_req,
        &base_req,
        DenyReason::RootEquivocation,
    );

    // 14d. RecoveryPending (High unelapsed challenge window)
    let mut st_rec = base_st.clone();
    st_rec.recovery_pending = true;
    st_rec.recovery_start_epoch = 180;
    check_reason(
        &base_oracle,
        &st_rec,
        &base_req,
        DenyReason::RecoveryPending,
    );

    // 14e. StaleRootManifest (old intent_root_epoch on High; grandfathered on Low/Medium)
    let mut r_old_root = base_req.clone();
    r_old_root.intent_root_epoch = 1;
    check_reason(
        &base_oracle,
        &base_st,
        &r_old_root,
        DenyReason::StaleRootManifest,
    );
    let mut r_low_gf = r_old_root;
    r_low_gf.tier = Tier::Low;
    let k_gf = evaluate_intent(&base_oracle, &base_st, &r_low_gf);
    let c_gf = engine
        .evaluate_intent(&base_oracle, &base_st, &r_low_gf, 1)
        .expect("cedar eval grandfather");
    assert_eq!(k_gf.decision, DecisionKind::Permit);
    assert_eq!(c_gf.receipt, k_gf);

    // 15. PolicyForbid
    let mut r = base_req;
    r.policy_forbid_flag = true;
    check_reason(&base_oracle, &base_st, &r, DenyReason::PolicyForbid);
}

#[test]
fn lean_golden_vectors_exact_sim_core_and_cedar_parity() {
    let engine = PolicyEngine::default_embedded().expect("engine");
    let vec_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/lean_golden_vectors.json");
    let suite = GoldenVectorSuite::from_file(&vec_path).expect("load lean_golden_vectors.json");
    assert!(
        suite.vector_count >= 620,
        "expected >= 620 Lean golden vectors, got {}",
        suite.vector_count
    );

    let mut seen_reasons = BTreeSet::new();
    let mut permits = 0usize;
    for v in &suite.vectors {
        let oracle = ListOracle::new(v.valid_signatures.clone());
        let core_receipt = evaluate_intent(&oracle, &v.state, &v.request);
        assert_eq!(
            core_receipt, v.expected_receipt,
            "sim-core receipt mismatch on vector {}",
            v.id
        );
        let cedar_out = engine
            .evaluate_intent(&oracle, &v.state, &v.request, 1)
            .unwrap_or_else(|e| panic!("Cedar eval failed on vector {}: {e}", v.id));
        assert!(
            cedar_out.diagnostics.is_empty(),
            "Cedar runtime diagnostics on vector {}: {:?}",
            v.id,
            cedar_out.diagnostics
        );
        assert_eq!(
            cedar_out.receipt, v.expected_receipt,
            "Cedar receipt mismatch on vector {}",
            v.id
        );
        if v.expected_decision == DecisionKind::Permit {
            permits += 1;
        } else if let Some(r) = v.expected_deny_reason {
            seen_reasons.insert(r.as_str());
        }
    }

    assert!(permits > 0, "expected at least one Permit vector");
    assert_eq!(
        seen_reasons.len(),
        DenyReason::ALL.len(),
        "expected all 23 DenyReason variants covered in lean_golden_vectors.json, got {seen_reasons:?}"
    );
}
