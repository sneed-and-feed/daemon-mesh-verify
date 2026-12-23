//! Feature-gated SMT policy verification suite (`--features symcc`) using
//! `cedar-policy-symcc 0.9.1` and `cvc5`.
//!
//! Proves three formal properties directly over `policies/daemon.cedar` +
//! `policies/daemon.cedarschema` across all 64-bit `Long`, `String`, and `Bool` inputs:
//! 1. No dead, pairwise-subsumed, or operationally redundant `forbid` rules (and zero eval
//!    errors / 64-bit Long overflow errors).
//! 2. Exact SMT equivalence and unsafe-disjointness across all three action tiers:
//!    - `InvokeLow` and `InvokeMedium`: no permit if ANY shared chain structural/sig/scope,
//!      depth `[1, maxDepth]`, validity window `0 <= maxChainNotBefore <= nowSec <= minChainExpiry`,
//!      non-revoked, non-equivocator, policy-forbid, or manifest/root-epoch guard
//!      (`0 <= manifestEpoch == rootEpoch`, `0 <= intentRootEpoch <= rootEpoch`) fails, plus
//!      `causalAnchored` for `InvokeMedium`, while explicitly locking the intentional
//!      grandfathering boundary (`intentRootEpoch <= rootEpoch`) and scoping of
//!      `rootEquivocated`/`recoveryPending`/witness/presence guards to `InvokeHigh`.
//!    - `InvokeHigh`: no permit if ANY shared guard, witness quorum
//!      `quorumK >= 1 && distinctVerifiedWitnesses >= quorumK`, distance
//!      `0 <= maxWitnessDistanceCm <= radiusCm`, witness freshness
//!      `0 <= oldestWitnessAgeSec <= maxWitnessAgeSec`, signed user-presence attestation
//!      (`presencePresent`, enrolled, challenge-bound, sig valid, user-verified, and
//!      `0 <= presenceAttestedAt <= localClockSec && localClockSec - presenceAttestedAt <= maxPresenceAgeSec`),
//!      strict current-epoch intent (`intentRootEpoch == rootEpoch`), non-equivocated root,
//!      or recovery-delay clearance fails.
//! 3. Every `forbid` rule strictly dominates all `permit` rules (zero escalation paths).

#![cfg(feature = "symcc")]

use std::str::FromStr;

use cedar_policy::{Effect, Policy, PolicyId, PolicySet};
use sim_policy::PolicyEngine;
use sim_policy::symcc_support::{
    CedarSymCompiler, CompiledPolicy, CompiledPolicySet, CompiledSchema, LocalSolver, block_on,
    cvc5_available, daemon_request_envs,
};

fn require_or_skip_cvc5() -> bool {
    if cvc5_available() {
        return true;
    }
    if std::env::var("SIM_POLICY_REQUIRE_CVC5").as_deref() == Ok("1") {
        panic!("SIM_POLICY_REQUIRE_CVC5=1 is set, but `cvc5` was not found on PATH or $CVC5");
    }
    eprintln!("SKIP symcc SMT solver execution (cvc5 not found on PATH or $CVC5)");
    false
}

/// Rewrite a `forbid (...)` policy text into an otherwise identical `permit (...)` policy
/// so `check_disjoint_opt(pset, forbid_as_permit)` directly tests whether `pset` can EVER
/// allow a request matched by the `forbid` rule.
fn forbid_policy_as_permit(policy: &Policy) -> Policy {
    let text = policy.to_string();
    let rewritten = text.replacen("forbid", "permit", 1);
    Policy::parse(Some(policy.id().clone()), &rewritten)
        .expect("rewriting forbid to permit must parse cleanly")
}

fn build_augmented_policy_set(engine: &PolicyEngine) -> PolicySet {
    let allow_all = Policy::parse(
        Some(PolicyId::new("unconditional-allow-all")),
        r#"
        @id("unconditional-allow-all")
        permit (
          principal is DaemonMesh::Daemon,
          action in [
            DaemonMesh::Action::"InvokeLow",
            DaemonMesh::Action::"InvokeMedium",
            DaemonMesh::Action::"InvokeHigh"
          ],
          resource is DaemonMesh::IntentTarget
        );
        "#,
    )
    .expect("parse allow_all");

    let mut augmented_policies: Vec<Policy> = engine.policies().policies().cloned().collect();
    augmented_policies.push(allow_all);
    PolicySet::from_policies(augmented_policies).expect("build augmented PolicySet")
}

fn build_safe_and_unsafe_high_specs() -> (PolicySet, PolicySet) {
    let safe_high_spec = PolicySet::from_str(
        r#"
        permit (
          principal is DaemonMesh::Daemon,
          action == DaemonMesh::Action::"InvokeHigh",
          resource is DaemonMesh::IntentTarget
        )
        when {
          context.chainSigsAndScopeValid &&
          context.causalAnchored &&
          context.chainDepth >= 1 &&
          context.maxDepth >= 1 &&
          context.chainDepth <= context.maxDepth &&
          context.nowSec >= 0 &&
          context.maxChainNotBefore >= 0 &&
          context.minChainExpiry >= 0 &&
          context.nowSec >= context.maxChainNotBefore &&
          context.nowSec <= context.minChainExpiry &&
          !principal.revoked &&
          !context.hasRevokedActorOrCid &&
          !principal.equivocating &&
          !context.hasEquivocator &&
          !context.policyForbidFlag &&
          context.quorumK >= 1 &&
          context.distinctVerifiedWitnesses >= context.quorumK &&
          context.radiusCm >= 0 &&
          context.maxWitnessDistanceCm >= 0 &&
          context.maxWitnessDistanceCm <= context.radiusCm &&
          context.maxWitnessAgeSec >= 0 &&
          context.oldestWitnessAgeSec >= 0 &&
          context.oldestWitnessAgeSec <= context.maxWitnessAgeSec &&
          context.presencePresent &&
          context.presenceKeyEnrolled &&
          context.presenceChallengeBound &&
          context.presenceSigValid &&
          context.presenceUserVerified &&
          context.presenceAttestedAt >= 0 &&
          context.localClockSec >= 0 &&
          context.maxPresenceAgeSec >= 0 &&
          context.presenceAttestedAt <= context.localClockSec &&
          (context.localClockSec - context.presenceAttestedAt) <= context.maxPresenceAgeSec &&
          context.rootEpoch >= 0 &&
          context.manifestEpoch == context.rootEpoch &&
          context.intentRootEpoch == context.rootEpoch &&
          !context.rootEquivocated &&
          (!context.recoveryPending ||
            (context.recoveryDelayEpochs >= 0 &&
             context.epochsSinceRecoveryStart >= 0 &&
             context.epochsSinceRecoveryStart >= context.recoveryDelayEpochs))
        };
        "#,
    )
    .expect("parse safe_high_spec");

    let unsafe_high_spec = PolicySet::from_str(
        r#"
        permit (
          principal is DaemonMesh::Daemon,
          action == DaemonMesh::Action::"InvokeHigh",
          resource is DaemonMesh::IntentTarget
        )
        when {
          !context.chainSigsAndScopeValid ||
          !context.causalAnchored ||
          context.chainDepth < 1 ||
          context.maxDepth < 1 ||
          context.chainDepth > context.maxDepth ||
          context.nowSec < 0 ||
          context.maxChainNotBefore < 0 ||
          context.minChainExpiry < 0 ||
          context.nowSec < context.maxChainNotBefore ||
          context.nowSec > context.minChainExpiry ||
          principal.revoked ||
          context.hasRevokedActorOrCid ||
          principal.equivocating ||
          context.hasEquivocator ||
          context.policyForbidFlag ||
          context.quorumK < 1 ||
          context.distinctVerifiedWitnesses < context.quorumK ||
          context.radiusCm < 0 ||
          context.maxWitnessDistanceCm < 0 ||
          context.maxWitnessDistanceCm > context.radiusCm ||
          context.maxWitnessAgeSec < 0 ||
          context.oldestWitnessAgeSec < 0 ||
          context.oldestWitnessAgeSec > context.maxWitnessAgeSec ||
          !context.presencePresent ||
          !context.presenceKeyEnrolled ||
          !context.presenceChallengeBound ||
          !context.presenceSigValid ||
          !context.presenceUserVerified ||
          context.presenceAttestedAt < 0 ||
          context.localClockSec < 0 ||
          context.maxPresenceAgeSec < 0 ||
          context.presenceAttestedAt > context.localClockSec ||
          (context.localClockSec - context.presenceAttestedAt) > context.maxPresenceAgeSec ||
          context.rootEpoch < 0 ||
          context.manifestEpoch < 0 ||
          context.manifestEpoch != context.rootEpoch ||
          context.intentRootEpoch < 0 ||
          context.intentRootEpoch != context.rootEpoch ||
          context.rootEquivocated ||
          (context.recoveryPending &&
            (context.recoveryDelayEpochs < 0 ||
             context.epochsSinceRecoveryStart < 0 ||
             context.epochsSinceRecoveryStart < context.recoveryDelayEpochs))
        };
        "#,
    )
    .expect("parse unsafe_high_spec");

    (safe_high_spec, unsafe_high_spec)
}

fn build_safe_and_unsafe_shared_tier_specs(
    action: &str,
    require_causal_anchor: bool,
) -> (PolicySet, PolicySet) {
    let safe_causal = if require_causal_anchor {
        "          context.causalAnchored &&\n"
    } else {
        ""
    };
    let unsafe_causal = if require_causal_anchor {
        "          !context.causalAnchored ||\n"
    } else {
        ""
    };

    let safe_src = format!(
        r#"
        permit (
          principal is DaemonMesh::Daemon,
          action == DaemonMesh::Action::"{action}",
          resource is DaemonMesh::IntentTarget
        )
        when {{
          context.chainSigsAndScopeValid &&
{safe_causal}          context.chainDepth >= 1 &&
          context.maxDepth >= 1 &&
          context.chainDepth <= context.maxDepth &&
          context.nowSec >= 0 &&
          context.maxChainNotBefore >= 0 &&
          context.minChainExpiry >= 0 &&
          context.nowSec >= context.maxChainNotBefore &&
          context.nowSec <= context.minChainExpiry &&
          !principal.revoked &&
          !context.hasRevokedActorOrCid &&
          !principal.equivocating &&
          !context.hasEquivocator &&
          !context.policyForbidFlag &&
          context.rootEpoch >= 0 &&
          context.manifestEpoch >= 0 &&
          context.manifestEpoch == context.rootEpoch &&
          context.intentRootEpoch >= 0 &&
          context.intentRootEpoch <= context.rootEpoch
        }};
        "#
    );

    let unsafe_src = format!(
        r#"
        permit (
          principal is DaemonMesh::Daemon,
          action == DaemonMesh::Action::"{action}",
          resource is DaemonMesh::IntentTarget
        )
        when {{
          !context.chainSigsAndScopeValid ||
{unsafe_causal}          context.chainDepth < 1 ||
          context.maxDepth < 1 ||
          context.chainDepth > context.maxDepth ||
          context.nowSec < 0 ||
          context.maxChainNotBefore < 0 ||
          context.minChainExpiry < 0 ||
          context.nowSec < context.maxChainNotBefore ||
          context.nowSec > context.minChainExpiry ||
          principal.revoked ||
          context.hasRevokedActorOrCid ||
          principal.equivocating ||
          context.hasEquivocator ||
          context.policyForbidFlag ||
          context.rootEpoch < 0 ||
          context.manifestEpoch < 0 ||
          context.manifestEpoch != context.rootEpoch ||
          context.intentRootEpoch < 0 ||
          context.intentRootEpoch > context.rootEpoch
        }};
        "#
    );

    let safe_spec = PolicySet::from_str(&safe_src)
        .unwrap_or_else(|e| panic!("parse safe spec for {action}: {e}"));
    let unsafe_spec = PolicySet::from_str(&unsafe_src)
        .unwrap_or_else(|e| panic!("parse unsafe spec for {action}: {e}"));

    (safe_spec, unsafe_spec)
}

fn build_safe_and_unsafe_low_specs() -> (PolicySet, PolicySet) {
    build_safe_and_unsafe_shared_tier_specs("InvokeLow", false)
}

fn build_safe_and_unsafe_medium_specs() -> (PolicySet, PolicySet) {
    build_safe_and_unsafe_shared_tier_specs("InvokeMedium", true)
}

#[test]
fn symcc_compiles_schema_and_policies_without_solver() {
    let engine = PolicyEngine::default_embedded().expect("embedded schema and policies");
    let compiled_schema =
        CompiledSchema::new(engine.schema()).expect("daemon.cedarschema must compile for SymCC");
    let envs = daemon_request_envs();
    assert_eq!(envs.len(), 3);

    let augmented_pset = build_augmented_policy_set(&engine);
    let (safe_low_spec, unsafe_low_spec) = build_safe_and_unsafe_low_specs();
    let (safe_medium_spec, unsafe_medium_spec) = build_safe_and_unsafe_medium_specs();
    let (safe_high_spec, unsafe_high_spec) = build_safe_and_unsafe_high_specs();

    for (label, req_env) in &envs {
        let _compiled_pset =
            CompiledPolicySet::compile(engine.policies(), req_env, &compiled_schema)
                .unwrap_or_else(|e| panic!("failed to compile PolicySet for {label}: {e}"));
        let _compiled_aug = CompiledPolicySet::compile(&augmented_pset, req_env, &compiled_schema)
            .unwrap_or_else(|e| panic!("failed to compile augmented PolicySet for {label}: {e}"));
        for policy in engine.policies().policies() {
            let _compiled_pol = CompiledPolicy::compile(policy, req_env, &compiled_schema)
                .unwrap_or_else(|e| {
                    panic!("failed to compile policy {} for {label}: {e}", policy.id())
                });
        }
    }

    for (label, safe_spec, unsafe_spec) in [
        ("InvokeLow", &safe_low_spec, &unsafe_low_spec),
        ("InvokeMedium", &safe_medium_spec, &unsafe_medium_spec),
        ("InvokeHigh", &safe_high_spec, &unsafe_high_spec),
    ] {
        let (_, tier_env) = envs
            .iter()
            .find(|(env_label, _)| *env_label == label)
            .unwrap_or_else(|| panic!("{label} env"));
        let _c_safe = CompiledPolicySet::compile(safe_spec, tier_env, &compiled_schema)
            .unwrap_or_else(|e| panic!("safe spec for {label} must compile for SymCC: {e}"));
        let _c_unsafe = CompiledPolicySet::compile(unsafe_spec, tier_env, &compiled_schema)
            .unwrap_or_else(|e| panic!("unsafe spec for {label} must compile for SymCC: {e}"));
        for policy in safe_spec.policies().chain(unsafe_spec.policies()) {
            let _c_pol = CompiledPolicy::compile(policy, tier_env, &compiled_schema)
                .unwrap_or_else(|e| panic!("spec policy for {label} must compile for SymCC: {e}"));
        }
    }
}

#[test]
fn symcc_invariant_1_no_dead_subsumed_or_redundant_forbid_rules() {
    if !require_or_skip_cvc5() {
        return;
    }

    let engine = PolicyEngine::default_embedded().expect("engine");
    let compiled_schema = CompiledSchema::new(engine.schema()).expect("compiled schema");
    let envs = daemon_request_envs();
    let forbids: Vec<&Policy> = engine
        .policies()
        .policies()
        .filter(|p| p.effect() == Effect::Forbid)
        .collect();
    assert_eq!(
        forbids.len(),
        16,
        "expected 16 explicit forbid guards in daemon.cedar"
    );

    block_on(async {
        let solver = LocalSolver::cvc5().expect("spawn cvc5");
        let mut compiler = CedarSymCompiler::new(solver).expect("init CedarSymCompiler");

        // 1a. No policy in daemon.cedar can ever produce a runtime evaluation or overflow error.
        for (label, req_env) in &envs {
            for policy in engine.policies().policies() {
                let c_pol = CompiledPolicy::compile(policy, req_env, &compiled_schema)
                    .expect("compile policy");
                let never_errors = compiler
                    .check_never_errors_opt(&c_pol)
                    .await
                    .expect("check_never_errors_opt");
                assert!(
                    never_errors,
                    "policy {} can error on request env {label}",
                    policy.id()
                );
            }
        }

        // 1b. Every forbid rule is non-dead (matches at least one valid request).
        for f in &forbids {
            let mut matched_some_env = false;
            for (_, req_env) in &envs {
                let cf = CompiledPolicy::compile(f, req_env, &compiled_schema).expect("compile");
                let never_matches = compiler
                    .check_never_matches_opt(&cf)
                    .await
                    .expect("check_never_matches_opt");
                if !never_matches {
                    matched_some_env = true;
                    break;
                }
            }
            assert!(
                matched_some_env,
                "forbid policy {} is dead code (never matches any action)",
                f.id()
            );
        }

        // 1c. No forbid rule is pairwise subsumed by any other forbid rule across all actions.
        for (i, fi) in forbids.iter().enumerate() {
            for (j, fj) in forbids.iter().enumerate() {
                if i == j {
                    continue;
                }
                let mut subsumed_everywhere = true;
                for (_, req_env) in &envs {
                    let cfi =
                        CompiledPolicy::compile(fi, req_env, &compiled_schema).expect("compile fi");
                    let cfj =
                        CompiledPolicy::compile(fj, req_env, &compiled_schema).expect("compile fj");
                    let implies = compiler
                        .check_matches_implies_opt(&cfi, &cfj)
                        .await
                        .expect("check_matches_implies_opt");
                    if !implies {
                        subsumed_everywhere = false;
                        break;
                    }
                }
                assert!(
                    !subsumed_everywhere,
                    "forbid policy {} is subsumed by {}",
                    fi.id(),
                    fj.id()
                );
            }
        }

        // 1d. Every forbid rule is operationally active: removing it changes authorization decisions.
        for f in &forbids {
            let reduced_policies = engine
                .policies()
                .policies()
                .filter(|p| p.id() != f.id())
                .cloned();
            let reduced_pset =
                PolicySet::from_policies(reduced_policies).expect("build reduced PolicySet");

            let mut makes_difference = false;
            for (_, req_env) in &envs {
                let c_full =
                    CompiledPolicySet::compile(engine.policies(), req_env, &compiled_schema)
                        .expect("compile full");
                let c_reduced =
                    CompiledPolicySet::compile(&reduced_pset, req_env, &compiled_schema)
                        .expect("compile reduced");
                let equiv = compiler
                    .check_equivalent_opt(&c_full, &c_reduced)
                    .await
                    .expect("check_equivalent_opt");
                if !equiv {
                    makes_difference = true;
                    break;
                }
            }
            assert!(
                makes_difference,
                "forbid policy {} is operationally redundant (removing it yields an equivalent policy set)",
                f.id()
            );
        }
    });
}

#[test]
fn symcc_invariant_2_tier_high_requires_all_security_guards() {
    if !require_or_skip_cvc5() {
        return;
    }

    let engine = PolicyEngine::default_embedded().expect("engine");
    let compiled_schema = CompiledSchema::new(engine.schema()).expect("compiled schema");
    let envs = daemon_request_envs();
    let (_, high_env) = envs
        .iter()
        .find(|(label, _)| *label == "InvokeHigh")
        .expect("InvokeHigh env");

    let (safe_high_spec, unsafe_high_spec) = build_safe_and_unsafe_high_specs();

    block_on(async {
        let solver = LocalSolver::cvc5().expect("spawn cvc5");
        let mut compiler = CedarSymCompiler::new(solver).expect("init CedarSymCompiler");

        let c_full = CompiledPolicySet::compile(engine.policies(), high_env, &compiled_schema)
            .expect("compile full");
        let c_safe = CompiledPolicySet::compile(&safe_high_spec, high_env, &compiled_schema)
            .expect("compile safe spec");
        let c_unsafe = CompiledPolicySet::compile(&unsafe_high_spec, high_env, &compiled_schema)
            .expect("compile unsafe spec");

        let implies_safe = compiler
            .check_implies_opt(&c_full, &c_safe)
            .await
            .expect("check_implies_opt");
        assert!(
            implies_safe,
            "InvokeHigh permitted a request violating required numeric/presence safety invariants"
        );

        let equiv_safe = compiler
            .check_equivalent_opt(&c_full, &c_safe)
            .await
            .expect("check_equivalent_opt");
        assert!(
            equiv_safe,
            "InvokeHigh authorization behavior must be exactly equivalent to safe_high_spec"
        );

        let disjoint_unsafe = compiler
            .check_disjoint_opt(&c_full, &c_unsafe)
            .await
            .expect("check_disjoint_opt");
        assert!(
            disjoint_unsafe,
            "InvokeHigh must be strictly disjoint from any unsafe high-tier request"
        );
    });
}

#[test]
fn symcc_invariant_2b_low_and_medium_tier_exact_equivalence_and_safety() {
    if !require_or_skip_cvc5() {
        return;
    }

    let engine = PolicyEngine::default_embedded().expect("engine");
    let compiled_schema = CompiledSchema::new(engine.schema()).expect("compiled schema");
    let envs = daemon_request_envs();

    let tier_specs = [
        ("InvokeLow", build_safe_and_unsafe_low_specs()),
        ("InvokeMedium", build_safe_and_unsafe_medium_specs()),
    ];

    block_on(async {
        let solver = LocalSolver::cvc5().expect("spawn cvc5");
        let mut compiler = CedarSymCompiler::new(solver).expect("init CedarSymCompiler");

        for (label, (safe_spec, unsafe_spec)) in &tier_specs {
            let (_, tier_env) = envs
                .iter()
                .find(|(env_label, _)| env_label == label)
                .unwrap_or_else(|| panic!("{label} env"));

            assert_eq!(
                safe_spec.policies().count(),
                1,
                "{label} safe_spec must contain exactly one policy"
            );
            assert_eq!(
                unsafe_spec.policies().count(),
                1,
                "{label} unsafe_spec must contain exactly one policy"
            );

            for (spec_kind, spec_set) in [("safe", safe_spec), ("unsafe", unsafe_spec)] {
                for policy in spec_set.policies() {
                    let c_pol = CompiledPolicy::compile(policy, tier_env, &compiled_schema)
                        .unwrap_or_else(|e| {
                            panic!("compile {spec_kind} spec policy for {label}: {e}")
                        });
                    let never_errors = compiler
                        .check_never_errors_opt(&c_pol)
                        .await
                        .unwrap_or_else(|e| {
                            panic!("check_never_errors_opt ({spec_kind}, {label}): {e}")
                        });
                    assert!(
                        never_errors,
                        "{label} {spec_kind} spec policy can produce an evaluation error"
                    );
                }
            }

            let c_full = CompiledPolicySet::compile(engine.policies(), tier_env, &compiled_schema)
                .unwrap_or_else(|e| panic!("compile full PolicySet for {label}: {e}"));
            let c_safe = CompiledPolicySet::compile(safe_spec, tier_env, &compiled_schema)
                .unwrap_or_else(|e| panic!("compile safe spec for {label}: {e}"));
            let c_unsafe = CompiledPolicySet::compile(unsafe_spec, tier_env, &compiled_schema)
                .unwrap_or_else(|e| panic!("compile unsafe spec for {label}: {e}"));

            let implies_safe = compiler
                .check_implies_opt(&c_full, &c_safe)
                .await
                .unwrap_or_else(|e| panic!("check_implies_opt ({label}): {e}"));
            assert!(
                implies_safe,
                "{label} permitted a request violating required shared/tier safety invariants"
            );

            // Exact biconditional characterization of `InvokeLow` and `InvokeMedium`:
            // locks all shared guards (and `causalAnchored` for Medium), explicitly locks
            // the intentional grandfathering boundary `0 <= intentRootEpoch <= rootEpoch`,
            // and locks that `rootEquivocated`, `recoveryPending`, witness, and presence
            // guards are scoped strictly to `InvokeHigh`.
            let equiv_safe = compiler
                .check_equivalent_opt(&c_full, &c_safe)
                .await
                .unwrap_or_else(|e| panic!("check_equivalent_opt ({label}): {e}"));
            assert!(
                equiv_safe,
                "{label} authorization behavior must be exactly equivalent to its safe tier spec"
            );

            // Disjointness from every unsafe condition across shared chain, depth, time,
            // revocation, equivocation, policy-forbid, manifest/root-epoch, and (for Medium)
            // causal-anchor guards.
            let disjoint_unsafe = compiler
                .check_disjoint_opt(&c_full, &c_unsafe)
                .await
                .unwrap_or_else(|e| panic!("check_disjoint_opt ({label}): {e}"));
            assert!(
                disjoint_unsafe,
                "{label} must be strictly disjoint from any unsafe {label} request"
            );
        }
    });
}

#[test]
fn symcc_invariant_3_forbid_strictly_dominates_permit() {
    if !require_or_skip_cvc5() {
        return;
    }

    let engine = PolicyEngine::default_embedded().expect("engine");
    let compiled_schema = CompiledSchema::new(engine.schema()).expect("compiled schema");
    let envs = daemon_request_envs();

    // Even if an unconditional `permit (principal, action, resource)` were added,
    // every `forbid` rule in daemon.cedar MUST still strictly dominate and deny.
    let augmented_pset = build_augmented_policy_set(&engine);

    let forbids: Vec<&Policy> = engine
        .policies()
        .policies()
        .filter(|p| p.effect() == Effect::Forbid)
        .collect();

    block_on(async {
        let solver = LocalSolver::cvc5().expect("spawn cvc5");
        let mut compiler = CedarSymCompiler::new(solver).expect("init CedarSymCompiler");

        for (label, req_env) in &envs {
            let c_full = CompiledPolicySet::compile(engine.policies(), req_env, &compiled_schema)
                .expect("compile full");
            let c_aug = CompiledPolicySet::compile(&augmented_pset, req_env, &compiled_schema)
                .expect("compile augmented");

            for f in &forbids {
                let f_permit = forbid_policy_as_permit(f);
                let f_permit_set =
                    PolicySet::from_policies(std::iter::once(f_permit)).expect("singleton");
                let c_f_permit =
                    CompiledPolicySet::compile(&f_permit_set, req_env, &compiled_schema)
                        .expect("compile f_as_permit");

                let disjoint_full = compiler
                    .check_disjoint_opt(&c_full, &c_f_permit)
                    .await
                    .expect("check_disjoint_opt full");
                assert!(
                    disjoint_full,
                    "forbid {} failed to dominate daemon.cedar permits on {label}",
                    f.id()
                );

                let disjoint_aug = compiler
                    .check_disjoint_opt(&c_aug, &c_f_permit)
                    .await
                    .expect("check_disjoint_opt augmented");
                assert!(
                    disjoint_aug,
                    "forbid {} failed to dominate unconditional permit on {label}",
                    f.id()
                );
            }
        }
    });
}
