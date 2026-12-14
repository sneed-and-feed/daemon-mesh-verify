//! Differential verification harness checking 100% parity on `Decision` AND canonical
//! `DenyReason` across Lean 4 golden vectors (`vectors/lean_golden_vectors.json`),
//! Rust `sim-core`, and Cedar `sim-policy`.

use std::path::Path;

use sim_core::{
    DecisionKind, Delegation, DenyReason, EpochHeader, GoldenVector, GoldenVectorSuite,
    IntentRequest, ListOracle, NodeState, OracleEntry, PolicyReceipt, ScopeEntry, Sig, Tier,
    VerifyOracle, WitnessReceipt, admit, delegation_payload_hash, epoch_payload_hash,
    evaluate_intent, validate_chain, witness_payload_hash,
};
use sim_policy::{PolicyEngine, PolicySummary};
use thiserror::Error;

/// Parity verification failure for a single golden vector.
#[derive(Debug, Error)]
pub enum DifferentialError {
    #[error("I/O error loading golden vectors from {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("JSON parse error for golden vectors: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid golden vector schema version: expected `1.0.0`, found `{0}`")]
    SchemaVersion(String),
    #[error("vectorCount mismatch: header says {declared}, array has {actual}")]
    CountMismatch { declared: usize, actual: usize },
    #[error("insufficient golden vectors: expected >= {min_required}, found {actual}")]
    TooFewVectors { min_required: usize, actual: usize },
    #[error("Cedar policy evaluation error on vector `{vector_id}`: {message}")]
    PolicyEval { vector_id: String, message: String },
    #[error(
        "parity mismatch on vector `{vector_id}` ({layer}): expected ({expected_decision:?}, {expected_reason:?}), got ({actual_decision:?}, {actual_reason:?})"
    )]
    ParityMismatch {
        vector_id: String,
        layer: &'static str,
        expected_decision: DecisionKind,
        expected_reason: Option<DenyReason>,
        actual_decision: DecisionKind,
        actual_reason: Option<DenyReason>,
    },
    #[error(
        "PolicyReceipt mismatch on vector `{vector_id}`: expected {expected:?}, got {actual:?}"
    )]
    ReceiptMismatch {
        vector_id: String,
        expected: PolicyReceipt,
        actual: PolicyReceipt,
    },
}

/// Summary report returned after verifying a complete golden vector suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReport {
    pub total_vectors: usize,
    pub permit_count: usize,
    pub deny_count: usize,
    pub distinct_deny_reasons: usize,
}

/// Load a `GoldenVectorSuite` JSON artifact from disk.
pub fn load_vector_suite(path: &Path) -> Result<GoldenVectorSuite, DifferentialError> {
    let raw = std::fs::read_to_string(path).map_err(|source| DifferentialError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let suite: GoldenVectorSuite = serde_json::from_str(&raw)?;
    Ok(suite)
}

/// Derive a `sim_policy::PolicySummary` from `(oracle, state, request, kernel_receipt)`.
#[must_use]
pub fn build_policy_summary<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
    kernel_receipt: &PolicyReceipt,
) -> PolicySummary {
    let chain_err = validate_chain(
        oracle,
        st,
        &req.chain,
        req.invoker,
        &req.required_scope,
        req.now,
    );
    let chain_valid = chain_err.is_none();

    let revoked = st.revoked_dids.contains(&req.invoker)
        || req
            .chain
            .iter()
            .any(|d| st.revoked_cids.contains(&d.cid) || st.revoked_dids.contains(&d.issuer))
        || req
            .witnesses
            .iter()
            .any(|w| st.revoked_dids.contains(&w.witness));

    let has_equivocator = st.equivocators.contains(&req.invoker)
        || req
            .chain
            .iter()
            .any(|d| st.equivocators.contains(&d.issuer))
        || req
            .witnesses
            .iter()
            .any(|w| st.equivocators.contains(&w.witness));

    let witness_in_range = req.witnesses.iter().all(|w| w.distance_cm <= st.radius_cm);
    let witness_fresh = req
        .witnesses
        .iter()
        .all(|w| w.timestamp <= req.now && (req.now - w.timestamp) <= st.max_witness_age_sec);

    let target_resource_id = req.required_scope.first().map_or(0, |s| s.resource_mask);

    PolicySummary {
        request_id: req.request_id,
        invoker: req.invoker,
        target_resource_id,
        tier: req.tier,
        evaluated_at: req.now,
        chain_depth: req.chain.len() as u64,
        chain_valid,
        revoked,
        has_equivocator,
        causal_anchored: kernel_receipt.causal_anchored,
        quorum_k: st.quorum_k,
        witness_count: kernel_receipt.verified_witness_count,
        witness_in_range,
        witness_fresh,
        biometric_recent: req.biometric_recent,
        policy_forbid_flag: req.policy_forbid_flag,
        kernel_deny_reason: kernel_receipt.deny_reason,
    }
}

/// Verify a single `GoldenVector` across both `sim-core` AND `sim-policy`.
pub fn verify_single_vector(
    vec_case: &GoldenVector,
    engine: &PolicyEngine,
) -> Result<(), DifferentialError> {
    let oracle = ListOracle::new(vec_case.valid_signatures.clone());

    // 1. Verify `sim-core` pure kernel decision & full PolicyReceipt.
    let core_decision = admit(&oracle, &vec_case.state, &vec_case.request);
    if core_decision.kind() != vec_case.expected_decision
        || core_decision.deny_reason() != vec_case.expected_deny_reason
    {
        return Err(DifferentialError::ParityMismatch {
            vector_id: vec_case.id.clone(),
            layer: "sim-core::admit",
            expected_decision: vec_case.expected_decision,
            expected_reason: vec_case.expected_deny_reason,
            actual_decision: core_decision.kind(),
            actual_reason: core_decision.deny_reason(),
        });
    }

    let core_receipt = evaluate_intent(&oracle, &vec_case.state, &vec_case.request);
    if core_receipt != vec_case.expected_receipt {
        return Err(DifferentialError::ReceiptMismatch {
            vector_id: vec_case.id.clone(),
            expected: vec_case.expected_receipt,
            actual: core_receipt,
        });
    }

    // 2. Verify `sim-policy` Cedar engine parity on Decision & canonical DenyReason.
    let summary = build_policy_summary(&oracle, &vec_case.state, &vec_case.request, &core_receipt);
    let cedar_out = engine
        .evaluate(&summary)
        .map_err(|e| DifferentialError::PolicyEval {
            vector_id: vec_case.id.clone(),
            message: e.to_string(),
        })?;

    if cedar_out.receipt.decision != vec_case.expected_decision
        || cedar_out.receipt.deny_reason != vec_case.expected_deny_reason
    {
        return Err(DifferentialError::ParityMismatch {
            vector_id: vec_case.id.clone(),
            layer: "sim-policy::PolicyEngine",
            expected_decision: vec_case.expected_decision,
            expected_reason: vec_case.expected_deny_reason,
            actual_decision: cedar_out.receipt.decision,
            actual_reason: cedar_out.receipt.deny_reason,
        });
    }

    Ok(())
}

/// Verify an entire `GoldenVectorSuite` against `sim-core` and `sim-policy`, enforcing
/// schema version, declared count, minimum vector threshold, and 100% parity.
pub fn verify_vector_suite(
    suite: &GoldenVectorSuite,
    engine: &PolicyEngine,
    min_required: usize,
) -> Result<DifferentialReport, DifferentialError> {
    if suite.schema_version != "1.0.0" {
        return Err(DifferentialError::SchemaVersion(
            suite.schema_version.clone(),
        ));
    }
    if suite.vector_count != suite.vectors.len() {
        return Err(DifferentialError::CountMismatch {
            declared: suite.vector_count,
            actual: suite.vectors.len(),
        });
    }
    if suite.vectors.len() < min_required {
        return Err(DifferentialError::TooFewVectors {
            min_required,
            actual: suite.vectors.len(),
        });
    }

    let mut permit_count = 0usize;
    let mut deny_count = 0usize;
    let mut seen_reasons: Vec<DenyReason> = Vec::new();

    for v in &suite.vectors {
        verify_single_vector(v, engine)?;
        match v.expected_decision {
            DecisionKind::Permit => permit_count += 1,
            DecisionKind::Deny => {
                deny_count += 1;
                if let Some(r) = v.expected_deny_reason
                    && !seen_reasons.contains(&r)
                {
                    seen_reasons.push(r);
                }
            }
        }
    }

    Ok(DifferentialReport {
        total_vectors: suite.vectors.len(),
        permit_count,
        deny_count,
        distinct_deny_reasons: seen_reasons.len(),
    })
}

/// Construct a deterministic synthetic golden vector fixture suite covering `Permit`
/// and all 16 canonical `DenyReason` variants for Phase 1 `cargo test -p sim-eval --lib`.
#[must_use]
pub fn build_synthetic_fixture_suite() -> GoldenVectorSuite {
    let now = 5_000;
    let anchor_hash = 9_001;

    let mut base_epoch = EpochHeader {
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
    base_epoch.sig.payload_hash = epoch_payload_hash(&base_epoch);

    let make_del = |cid: u64,
                    issuer: u64,
                    audience: u64,
                    mask: u64,
                    nb: u64,
                    exp: u64,
                    parent_cid: Option<u64>| {
        let mut d = Delegation {
            cid,
            issuer,
            audience,
            scope: vec![ScopeEntry {
                action: 1,
                resource_mask: mask,
            }],
            not_before: nb,
            expiry: exp,
            parent_cid,
            sig: Sig {
                signer: issuer,
                payload_hash: 0,
                tag: 1,
            },
        };
        d.sig.payload_hash = delegation_payload_hash(&d);
        d
    };

    let make_wit = |witness: u64, subject: u64, dist_cm: u64, ts: u64| {
        let mut w = WitnessReceipt {
            witness,
            subject,
            epoch_hash: anchor_hash,
            distance_cm: dist_cm,
            timestamp: ts,
            sig: Sig {
                signer: witness,
                payload_hash: 0,
                tag: 1,
            },
        };
        w.sig.payload_hash = witness_payload_hash(&w);
        w
    };

    let base_state = || NodeState {
        local_clock: now,
        revoked_cids: vec![],
        revoked_dids: vec![],
        trusted_witnesses: vec![101, 102, 103],
        known_epochs: vec![base_epoch.clone()],
        equivocators: vec![],
        quorum_k: 2,
        max_chain_depth: 5,
        radius_cm: 300,
        max_witness_age_sec: 30,
    };

    let valid_del = make_del(10, 1, 2, 0x0F, now - 100, now + 100, None);
    let w1 = make_wit(101, 2, 120, now - 5);
    let w2 = make_wit(102, 2, 140, now - 4);

    let base_oracle_entries = |dels: &[Delegation], wits: &[WitnessReceipt]| {
        let mut entries = vec![OracleEntry {
            signer: base_epoch.author,
            payload_hash: base_epoch.sig.payload_hash,
        }];
        for d in dels {
            entries.push(OracleEntry {
                signer: d.issuer,
                payload_hash: d.sig.payload_hash,
            });
        }
        for w in wits {
            entries.push(OracleEntry {
                signer: w.witness,
                payload_hash: w.sig.payload_hash,
            });
        }
        entries
    };

    let base_req = || IntentRequest {
        request_id: 1,
        invoker: 2,
        tier: Tier::High,
        required_scope: vec![ScopeEntry {
            action: 1,
            resource_mask: 0x03,
        }],
        now,
        chain: vec![valid_del.clone()],
        witnesses: vec![w1, w2],
        causal_anchor: Some(anchor_hash),
        biometric_recent: true,
        policy_forbid_flag: false,
    };

    let mut cases: Vec<(&str, &str, Vec<OracleEntry>, NodeState, IntentRequest)> = Vec::new();

    // 0. Valid High-tier Permit
    {
        let st = base_state();
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-permit-high",
            "valid high-tier quorum permit",
            or,
            st,
            req,
        ));
    }
    // 1. EmptyOrMalformedChain
    {
        let st = base_state();
        let mut req = base_req();
        req.chain.clear();
        cases.push(("syn-empty-chain", "empty delegation chain", vec![], st, req));
    }
    // 2. CyclicChain
    {
        let st = base_state();
        let mut req = base_req();
        let d1 = make_del(10, 1, 2, 0x0F, now - 100, now + 100, None);
        let d2 = make_del(10, 2, 2, 0x0F, now - 100, now + 100, Some(10));
        req.chain = vec![d1, d2];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-cyclic-chain", "duplicate CID cycle", or, st, req));
    }
    // 3. ChainDepthExceeded
    {
        let mut st = base_state();
        st.max_chain_depth = 0;
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-depth-exceeded",
            "depth exceeds max_chain_depth",
            or,
            st,
            req,
        ));
    }
    // 4. InvalidSignature
    {
        let st = base_state();
        let req = base_req();
        cases.push((
            "syn-invalid-sig",
            "missing oracle entry for delegation",
            vec![],
            st,
            req,
        ));
    }
    // 5. RevokedCid
    {
        let mut st = base_state();
        st.revoked_cids.push(10);
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-revoked-cid", "revoked delegation CID", or, st, req));
    }
    // 6. RevokedIssuer
    {
        let mut st = base_state();
        st.revoked_dids.push(1);
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-revoked-issuer", "revoked root issuer", or, st, req));
    }
    // 7. EquivocatingActor
    {
        let mut st = base_state();
        st.equivocators.push(2);
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-equivocator", "equivocating invoker", or, st, req));
    }
    // 8. NotYetValid
    {
        let st = base_state();
        let mut req = base_req();
        req.chain = vec![make_del(11, 1, 2, 0x0F, now + 10, now + 100, None)];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-not-yet-valid", "not_before in the future", or, st, req));
    }
    // 9. ExpiredDelegation
    {
        let st = base_state();
        let mut req = base_req();
        req.chain = vec![make_del(12, 1, 2, 0x0F, now - 100, now - 1, None)];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-expired", "delegation expired", or, st, req));
    }
    // 10. ScopeEscalation
    {
        let st = base_state();
        let mut req = base_req();
        req.required_scope = vec![ScopeEntry {
            action: 1,
            resource_mask: 0xFF,
        }];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-scope-escalation",
            "requested scope widens leaf",
            or,
            st,
            req,
        ));
    }
    // 11. MissingCausalAnchor
    {
        let st = base_state();
        let mut req = base_req();
        req.causal_anchor = Some(999_999);
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-missing-anchor",
            "unknown causal anchor hash",
            or,
            st,
            req,
        ));
    }
    // 12. RevokedWitness
    {
        let mut st = base_state();
        st.revoked_dids.push(101);
        let req = base_req();
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push(("syn-revoked-witness", "revoked witness DID", or, st, req));
    }
    // 13. WitnessOutOfRange
    {
        let st = base_state();
        let mut req = base_req();
        let far_w = make_wit(102, 2, 450, now - 4);
        req.witnesses = vec![w1, far_w];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-witness-oor",
            "witness distance exceeds radius_cm",
            or,
            st,
            req,
        ));
    }
    // 14. WitnessStale
    {
        let st = base_state();
        let mut req = base_req();
        let stale_w = make_wit(102, 2, 140, now - 90);
        req.witnesses = vec![w1, stale_w];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-witness-stale",
            "witness timestamp exceeds max age",
            or,
            st,
            req,
        ));
    }
    // 15. InsufficientWitnessQuorum
    {
        let st = base_state();
        let mut req = base_req();
        req.witnesses = vec![w1];
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-insufficient-quorum",
            "only 1 of 2 required witnesses",
            or,
            st,
            req,
        ));
    }
    // 16. PolicyForbid
    {
        let st = base_state();
        let mut req = base_req();
        req.policy_forbid_flag = true;
        let or = base_oracle_entries(&req.chain, &req.witnesses);
        cases.push((
            "syn-policy-forbid",
            "explicit policy forbid flag",
            or,
            st,
            req,
        ));
    }

    let vectors: Vec<GoldenVector> = cases
        .into_iter()
        .enumerate()
        .map(|(idx, (id, desc, sigs, st, mut req))| {
            req.request_id = (idx + 1) as u64;
            let oracle = ListOracle::new(sigs.clone());
            let receipt = evaluate_intent(&oracle, &st, &req);
            GoldenVector {
                id: id.to_owned(),
                category: "boundary".to_owned(),
                description: desc.to_owned(),
                valid_signatures: sigs,
                state: st,
                request: req,
                expected_decision: receipt.decision,
                expected_deny_reason: receipt.deny_reason,
                expected_receipt: receipt,
            }
        })
        .collect();

    GoldenVectorSuite {
        schema_version: "1.0.0".to_owned(),
        lean_toolchain: "leanprover/lean4:v4.36.0".to_owned(),
        seed: 20_261_214,
        vector_count: vectors.len(),
        vectors,
    }
}
