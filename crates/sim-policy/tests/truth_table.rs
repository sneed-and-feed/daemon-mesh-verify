//! Exhaustive Cedar 4.15 decision-table equivalence verification (`tests/truth_table.rs`).
//!
//! Iterates the full Cartesian product (3,072 combinations) of abstract policy attributes:
//!   tier × chain_valid × revoked × has_equivocator × causal_anchored ×
//!   (quorum_k, witness_count) × witness_in_range × witness_fresh ×
//!   biometric_recent × policy_forbid_flag
//! and asserts 100% decision & canonical `DenyReason` parity between `policies/daemon.cedar`
//! and `sim-core`'s `PolicyKernel` mirror.

use sim_core::{
    DecisionKind, Delegation, DenyReason, EpochHeader, IntentRequest, ListOracle, NodeState,
    ScopeEntry, Sig, Tier, WitnessReceipt, delegation_payload_hash, epoch_payload_hash,
    evaluate_intent, witness_payload_hash,
};
use sim_policy::{PolicyEngine, PolicySummary, summarize_intent};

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
    biometric_recent: bool,
    policy_forbid_flag: bool,
) -> (ListOracle, NodeState, IntentRequest) {
    let mut oracle = ListOracle::default();
    let anchor_hash = 5000u64;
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
                payload_hash: 0,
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
        known_epochs: vec![known_epoch],
        equivocators: if has_equivocator { vec![1] } else { vec![] },
        quorum_k,
        max_chain_depth: 5,
        radius_cm: 300,
        max_witness_age_sec: 30,
    };

    let chain = if chain_valid {
        let d1 = sign_del(
            &mut oracle,
            Delegation {
                cid: 101,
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
                    payload_hash: 0,
                    tag: 0,
                },
            },
        );
        let d2 = sign_del(
            &mut oracle,
            Delegation {
                cid: 102,
                issuer: 2,
                audience: 3,
                scope: vec![ScopeEntry {
                    action: 1,
                    resource_mask: 0b0011,
                }],
                not_before: 20,
                expiry: 180,
                parent_cid: Some(101),
                sig: Sig {
                    signer: 2,
                    payload_hash: 0,
                    tag: 0,
                },
            },
        );
        vec![d1, d2]
    } else {
        // Malformed empty chain cleanly exercises `!chainValid`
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
                    payload_hash: 0,
                    tag: 0,
                },
            },
        );
        witnesses.push(w);
    }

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
        biometric_recent,
        policy_forbid_flag,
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
                                    for biometric_recent in bools {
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
                                                biometric_recent,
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
                                                bio={biometric_recent}, forbid={policy_forbid_flag})"
                                            );

                                            // Also verify pure abstract Cedar evaluation (without kernel_deny_reason hint)
                                            // produces identical Allow/Deny decisions and valid canonical DenyReason.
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

    assert_eq!(total_cases, 3 * 2 * 2 * 2 * 2 * 4 * 2 * 2 * 2 * 2);
    assert!(permit_cases > 0);
    assert!(deny_cases > 0);
}

#[test]
fn all_16_deny_reasons_exact_cedar_parity() {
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
        true,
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
        true,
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
    st.revoked_cids.push(101);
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
        true,
        false,
    );
    r.witnesses[2].sig.payload_hash ^= 1;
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
            epoch_hash: 5000,
            distance_cm: 999,
            timestamp: 95,
            sig: Sig {
                signer: 12,
                payload_hash: 0,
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
            epoch_hash: 5000,
            distance_cm: 100,
            timestamp: 10,
            sig: Sig {
                signer: 12,
                payload_hash: 0,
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

    // 13. PolicyForbid
    let mut r = base_req;
    r.biometric_recent = false;
    check_reason(&base_oracle, &base_st, &r, DenyReason::PolicyForbid);
}
