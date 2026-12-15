//! `sim-policy` — Validated Cedar 4.15 policy evaluation engine with 1:1 canonical
//! `DenyReason` parity against Lean 4 `DaemonSpec.PolicyKernel` and Rust `sim-core`.

#![forbid(unsafe_code)]

use std::path::Path;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use sim_core::{
    DecisionKind, DenyReason, Did, IntentRequest, NodeState, PolicyReceipt, Tier, Timestamp,
    VerifyOracle, admit, causal_anchor_resolved, qualified_witness_dids, validate_chain,
    witness_fresh, witness_in_range, witness_sig_valid,
};
use thiserror::Error;

/// Embedded canonical Cedar 4.15 schema (`policies/daemon.cedarschema`).
pub const EMBEDDED_SCHEMA: &str = include_str!("../../../policies/daemon.cedarschema");

/// Embedded canonical Cedar 4.15 policy set (`policies/daemon.cedar`).
pub const EMBEDDED_POLICIES: &str = include_str!("../../../policies/daemon.cedar");

/// Errors returned while loading, validating, or evaluating Cedar policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("I/O error reading policy artifact: {0}")]
    Io(#[from] std::io::Error),
    #[error("Cedar schema parse error: {0}")]
    SchemaParse(String),
    #[error("Cedar policy parse error: {0}")]
    PolicyParse(String),
    #[error("Cedar schema validation failed: {0}")]
    ValidationFailed(String),
    #[error("Cedar request/context evaluation error: {0}")]
    Evaluation(String),
}

/// Abstract policy decision summary mapped 1:1 into `policies/daemon.cedarschema`
/// `DaemonMesh` context attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySummary {
    pub request_id: u64,
    pub invoker: Did,
    pub target_resource_id: u64,
    pub tier: Tier,
    pub evaluated_at: Timestamp,
    pub chain_depth: u64,
    pub chain_valid: bool,
    pub revoked: bool,
    pub has_equivocator: bool,
    pub causal_anchored: bool,
    pub quorum_k: u64,
    pub witness_count: u64,
    pub witness_in_range: bool,
    pub witness_fresh: bool,
    pub biometric_recent: bool,
    pub policy_forbid_flag: bool,
    /// Canonical `DenyReason` derived from `sim-core` pre-checks when denied.
    pub kernel_deny_reason: Option<DenyReason>,
}

/// Cedar evaluation receipt wrapping the canonical `PolicyReceipt` with Cedar audit metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CedarPolicyReceipt {
    pub receipt: PolicyReceipt,
    pub fired_policies: Vec<String>,
    pub diagnostics: Vec<String>,
}

impl CedarPolicyReceipt {
    /// Serialize this audit receipt to compact deterministic JSON.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Map a concrete `(oracle, state, request)` tuple from `sim-core` into an abstract
/// `PolicySummary` preserving 100% biconditional equivalence with `PolicyKernel.lean`.
#[must_use]
pub fn summarize_intent<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
    target_resource_id: u64,
) -> PolicySummary {
    let kernel_decision = admit(oracle, st, req);
    let causal_anchored = causal_anchor_resolved(st, req);
    let witness_count = req.causal_anchor.map_or(0, |h| {
        qualified_witness_dids(oracle, st, req.invoker, h, req.now, &req.witnesses).len() as u64
    });

    let chain_err = validate_chain(
        oracle,
        st,
        &req.chain,
        req.invoker,
        &req.required_scope,
        req.now,
    );

    let chain_revoked_cid = req.chain.iter().any(|d| st.revoked_cids.contains(&d.cid));
    let chain_revoked_issuer = st.revoked_dids.contains(&req.invoker)
        || req
            .chain
            .iter()
            .any(|d| st.revoked_dids.contains(&d.issuer));
    let chain_equivocator = st.equivocators.contains(&req.invoker)
        || req
            .chain
            .iter()
            .any(|d| st.equivocators.contains(&d.issuer));

    // Witness bundle checks apply strictly to `Tier::High` (matching `PolicyKernel.lean`).
    let (witness_bad_sig, witness_revoked, witness_equivocator, in_range, fresh) =
        if req.tier == Tier::High {
            (
                req.witnesses.iter().any(|w| !witness_sig_valid(oracle, w)),
                req.witnesses
                    .iter()
                    .any(|w| st.revoked_dids.contains(&w.witness)),
                req.witnesses
                    .iter()
                    .any(|w| st.equivocators.contains(&w.witness)),
                req.witnesses.iter().all(|w| witness_in_range(st, w)),
                req.witnesses.iter().all(|w| witness_fresh(st, req.now, w)),
            )
        } else {
            (false, false, false, true, true)
        };

    let revoked = chain_revoked_cid || chain_revoked_issuer || witness_revoked;
    let has_equivocator = chain_equivocator || witness_equivocator;
    let chain_valid = chain_err.is_none() && !witness_bad_sig;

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
        causal_anchored,
        quorum_k: st.quorum_k,
        witness_count,
        witness_in_range: in_range,
        witness_fresh: fresh,
        biometric_recent: req.biometric_recent,
        policy_forbid_flag: req.policy_forbid_flag,
        kernel_deny_reason: kernel_decision.deny_reason(),
    }
}

/// Derive the canonical `DenyReason` purely from abstract `PolicySummary` attributes
/// following `PolicyKernel.lean`'s exact precedence order (1 -> 13).
#[must_use]
pub const fn canonical_abstract_deny_reason(
    summary: &PolicySummary,
    principal_revoked: bool,
    principal_equivocating: bool,
) -> Option<DenyReason> {
    let any_revoked = principal_revoked || summary.revoked;
    let any_equivocator = principal_equivocating || summary.has_equivocator;

    if !summary.chain_valid {
        return Some(DenyReason::EmptyOrMalformedChain);
    }
    if any_revoked {
        return Some(DenyReason::RevokedIssuer);
    }
    if any_equivocator {
        return Some(DenyReason::EquivocatingActor);
    }

    match summary.tier {
        Tier::Low => {
            if summary.policy_forbid_flag {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            }
        }
        Tier::Medium => {
            if !summary.causal_anchored {
                Some(DenyReason::MissingCausalAnchor)
            } else if summary.policy_forbid_flag {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            }
        }
        Tier::High => {
            if !summary.causal_anchored {
                Some(DenyReason::MissingCausalAnchor)
            } else if summary.quorum_k == 0 {
                Some(DenyReason::InsufficientWitnessQuorum)
            } else if !summary.witness_in_range {
                Some(DenyReason::WitnessOutOfRange)
            } else if !summary.witness_fresh {
                Some(DenyReason::WitnessStale)
            } else if summary.witness_count < summary.quorum_k {
                Some(DenyReason::InsufficientWitnessQuorum)
            } else if summary.policy_forbid_flag || !summary.biometric_recent {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            }
        }
    }
}

#[inline]
const fn clamp_i64(v: u64) -> i64 {
    if v > i64::MAX as u64 {
        i64::MAX
    } else {
        v as i64
    }
}

/// Clamp `(quorum_k, witness_count)` to Cedar `Long` (`i64`) while preserving
/// exact `quorum_k >= 1` and `witness_count >= quorum_k` comparisons across all `u64` inputs.
#[inline]
const fn clamp_quorum_pair(quorum_k: u64, witness_count: u64) -> (i64, i64) {
    let k = clamp_i64(quorum_k);
    let mut w = clamp_i64(witness_count);
    if witness_count < quorum_k && w >= k {
        w = k - 1;
    }
    (k, w)
}

/// Validated `cedar-policy` 4.15 policy evaluation engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    schema: Schema,
    policies: PolicySet,
}

impl PolicyEngine {
    /// Load and strictly validate the canonical embedded `daemon.cedarschema` + `daemon.cedar`.
    pub fn default_embedded() -> Result<Self, PolicyError> {
        Self::from_str_pair(EMBEDDED_SCHEMA, EMBEDDED_POLICIES)
    }

    /// Load and validate a Cedar schema and policy set from string slices (`ValidationMode::Strict`).
    pub fn from_str_pair(schema_src: &str, policy_src: &str) -> Result<Self, PolicyError> {
        let (schema, _warnings) = Schema::from_cedarschema_str(schema_src)
            .map_err(|e| PolicyError::SchemaParse(e.to_string()))?;
        let policies =
            PolicySet::from_str(policy_src).map_err(|e| PolicyError::PolicyParse(e.to_string()))?;

        let validator = Validator::new(schema.clone());
        let validation = validator.validate(&policies, ValidationMode::Strict);
        if !validation.validation_passed() {
            let errs = validation
                .validation_errors()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(PolicyError::ValidationFailed(errs));
        }

        Ok(Self { schema, policies })
    }

    /// Load and validate a Cedar schema and policy set from disk.
    pub fn from_files(schema_path: &Path, policy_path: &Path) -> Result<Self, PolicyError> {
        let schema_src = std::fs::read_to_string(schema_path)?;
        let policy_src = std::fs::read_to_string(policy_path)?;
        Self::from_str_pair(&schema_src, &policy_src)
    }

    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    #[must_use]
    pub const fn policies(&self) -> &PolicySet {
        &self.policies
    }

    /// Evaluate a `PolicySummary` through Cedar 4.15 `Authorizer::is_authorized` and emit
    /// a deterministic `CedarPolicyReceipt` with canonical `DenyReason` parity.
    pub fn evaluate(&self, summary: &PolicySummary) -> Result<CedarPolicyReceipt, PolicyError> {
        self.evaluate_with_principal_flags(summary, summary.revoked, summary.has_equivocator)
    }

    /// Evaluate a `PolicySummary` with explicit `Daemon` entity `revoked`/`equivocating` flags
    /// (allowing independent testing of principal attributes vs. context attributes).
    pub fn evaluate_with_principal_flags(
        &self,
        summary: &PolicySummary,
        principal_revoked: bool,
        principal_equivocating: bool,
    ) -> Result<CedarPolicyReceipt, PolicyError> {
        let daemon_ty = EntityTypeName::from_str("DaemonMesh::Daemon")
            .map_err(|e| PolicyError::Evaluation(e.to_string()))?;
        let target_ty = EntityTypeName::from_str("DaemonMesh::IntentTarget")
            .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let principal_uid = EntityUid::from_type_name_and_id(
            daemon_ty,
            EntityId::new(format!("d-{}", summary.invoker)),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            target_ty,
            EntityId::new(format!("r-{}", summary.target_resource_id)),
        );

        let action_str = match summary.tier {
            Tier::Low => "DaemonMesh::Action::\"InvokeLow\"",
            Tier::Medium => "DaemonMesh::Action::\"InvokeMedium\"",
            Tier::High => "DaemonMesh::Action::\"InvokeHigh\"",
        };
        let action_uid =
            EntityUid::from_str(action_str).map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        // Narrow FFI boundary: `cedar_policy::Entity::new` requires `HashMap` / `HashSet`.
        #[allow(clippy::disallowed_types)]
        let (principal_entity, resource_entity) = {
            use std::collections::{HashMap, HashSet};

            let mut principal_attrs = HashMap::with_capacity(3);
            principal_attrs.insert(
                "did".to_owned(),
                RestrictedExpression::new_long(clamp_i64(summary.invoker)),
            );
            principal_attrs.insert(
                "revoked".to_owned(),
                RestrictedExpression::new_bool(principal_revoked),
            );
            principal_attrs.insert(
                "equivocating".to_owned(),
                RestrictedExpression::new_bool(principal_equivocating),
            );
            let principal_entity =
                Entity::new(principal_uid.clone(), principal_attrs, HashSet::new())
                    .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

            let mut resource_attrs = HashMap::with_capacity(2);
            resource_attrs.insert(
                "resourceId".to_owned(),
                RestrictedExpression::new_long(clamp_i64(summary.target_resource_id)),
            );
            resource_attrs.insert(
                "requiredTier".to_owned(),
                RestrictedExpression::new_string(summary.tier.as_str().to_owned()),
            );
            let resource_entity = Entity::new(resource_uid.clone(), resource_attrs, HashSet::new())
                .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

            (principal_entity, resource_entity)
        };

        let entities =
            Entities::from_entities([principal_entity, resource_entity], Some(&self.schema))
                .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let (quorum_k_i64, witness_count_i64) =
            clamp_quorum_pair(summary.quorum_k, summary.witness_count);

        let context = Context::from_pairs([
            (
                "chainValid".to_owned(),
                RestrictedExpression::new_bool(summary.chain_valid),
            ),
            (
                "revoked".to_owned(),
                RestrictedExpression::new_bool(summary.revoked),
            ),
            (
                "hasEquivocator".to_owned(),
                RestrictedExpression::new_bool(summary.has_equivocator),
            ),
            (
                "causalAnchored".to_owned(),
                RestrictedExpression::new_bool(summary.causal_anchored),
            ),
            (
                "quorumK".to_owned(),
                RestrictedExpression::new_long(quorum_k_i64),
            ),
            (
                "witnessCount".to_owned(),
                RestrictedExpression::new_long(witness_count_i64),
            ),
            (
                "witnessInRange".to_owned(),
                RestrictedExpression::new_bool(summary.witness_in_range),
            ),
            (
                "witnessFresh".to_owned(),
                RestrictedExpression::new_bool(summary.witness_fresh),
            ),
            (
                "biometricRecent".to_owned(),
                RestrictedExpression::new_bool(summary.biometric_recent),
            ),
            (
                "policyForbidFlag".to_owned(),
                RestrictedExpression::new_bool(summary.policy_forbid_flag),
            ),
        ])
        .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let request = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            context,
            Some(&self.schema),
        )
        .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let authorizer = Authorizer::new();
        let response = authorizer.is_authorized(&request, &self.policies, &entities);

        let mut fired_policies: Vec<String> = response
            .diagnostics()
            .reason()
            .map(|pid| {
                self.policies
                    .policy(pid)
                    .and_then(|p| p.annotation("id"))
                    .map_or_else(|| pid.to_string(), ToString::to_string)
            })
            .collect();
        fired_policies.sort();

        let diagnostics: Vec<String> = response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect();

        let (decision, deny_reason) = match response.decision() {
            CedarDecision::Allow => (DecisionKind::Permit, None),
            CedarDecision::Deny => {
                let reason = summary
                    .kernel_deny_reason
                    .or_else(|| {
                        canonical_abstract_deny_reason(
                            summary,
                            principal_revoked,
                            principal_equivocating,
                        )
                    })
                    .unwrap_or(DenyReason::PolicyForbid);
                (DecisionKind::Deny, Some(reason))
            }
        };

        Ok(CedarPolicyReceipt {
            receipt: PolicyReceipt {
                request_id: summary.request_id,
                decision,
                deny_reason,
                evaluated_at: summary.evaluated_at,
                verified_witness_count: summary.witness_count,
                chain_depth: summary.chain_depth,
                causal_anchored: summary.causal_anchored,
            },
            fired_policies,
            diagnostics,
        })
    }

    /// Convenience helper combining `summarize_intent` and `evaluate` in one call
    /// (used by `sim-eval` and Gate 5a `differential_vectors`).
    pub fn evaluate_intent<O: VerifyOracle + ?Sized>(
        &self,
        oracle: &O,
        st: &NodeState,
        req: &IntentRequest,
        target_resource_id: u64,
    ) -> Result<CedarPolicyReceipt, PolicyError> {
        let summary = summarize_intent(oracle, st, req, target_resource_id);
        self.evaluate(&summary)
    }
}

#[cfg(feature = "symcc")]
pub mod symcc_support {
    //! Feature-gated `cedar-policy-symcc` SMT verification helpers.

    use std::future::Future;
    use std::str::FromStr;

    use cedar_policy::{EntityTypeName, EntityUid, RequestEnv};

    pub use cedar_policy_symcc;
    pub use cedar_policy_symcc::solver::LocalSolver;
    pub use cedar_policy_symcc::{
        CedarSymCompiler, CompiledPolicy, CompiledPolicySet, CompiledSchema,
    };

    /// Build the three `RequestEnv`s (`InvokeLow`, `InvokeMedium`, `InvokeHigh`)
    /// declared in `policies/daemon.cedarschema`.
    pub fn daemon_request_envs() -> Vec<(&'static str, RequestEnv)> {
        let principal = EntityTypeName::from_str("DaemonMesh::Daemon").expect("valid entity type");
        let resource =
            EntityTypeName::from_str("DaemonMesh::IntentTarget").expect("valid entity type");
        [
            ("InvokeLow", "DaemonMesh::Action::\"InvokeLow\""),
            ("InvokeMedium", "DaemonMesh::Action::\"InvokeMedium\""),
            ("InvokeHigh", "DaemonMesh::Action::\"InvokeHigh\""),
        ]
        .into_iter()
        .map(|(label, action_str)| {
            let action = EntityUid::from_str(action_str).expect("valid action uid");
            (
                label,
                RequestEnv::new(principal.clone(), action, resource.clone()),
            )
        })
        .collect()
    }

    /// Detect whether `cvc5` (via `CVC5` env var or `PATH`) is executable on the host.
    #[must_use]
    pub fn cvc5_available() -> bool {
        let bin = std::env::var("CVC5").unwrap_or_else(|_| "cvc5".to_owned());
        std::process::Command::new(bin)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    }

    /// Drive an async `cedar-policy-symcc` verification future on a single-threaded Tokio runtime.
    pub fn block_on<F: Future>(fut: F) -> F::Output {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to construct Tokio current-thread runtime for symcc");
        rt.block_on(fut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_and_policy_validate_strictly() {
        let engine = PolicyEngine::default_embedded()
            .expect("Cedar schema and policy set must pass strict validation");
        assert_eq!(engine.policies().policies().count(), 9);
    }

    #[test]
    fn principal_flags_trigger_forbid_rules_independently() {
        let engine = PolicyEngine::default_embedded().expect("engine");
        let base = PolicySummary {
            request_id: 1,
            invoker: 7,
            target_resource_id: 99,
            tier: Tier::High,
            evaluated_at: 100,
            chain_depth: 2,
            chain_valid: true,
            revoked: false,
            has_equivocator: false,
            causal_anchored: true,
            quorum_k: 2,
            witness_count: 2,
            witness_in_range: true,
            witness_fresh: true,
            biometric_recent: true,
            policy_forbid_flag: false,
            kernel_deny_reason: None,
        };

        let ok = engine.evaluate(&base).expect("allow");
        assert_eq!(ok.receipt.decision, DecisionKind::Permit);
        assert_eq!(ok.receipt.deny_reason, None);
        assert_eq!(ok.fired_policies, vec!["permit-high".to_owned()]);
        assert!(ok.to_json_string().is_ok());

        // Principal revoked alone MUST trigger forbid-revoked-actor.
        let p_rev = engine
            .evaluate_with_principal_flags(&base, true, false)
            .expect("deny principal revoked");
        assert_eq!(p_rev.receipt.decision, DecisionKind::Deny);
        assert_eq!(p_rev.receipt.deny_reason, Some(DenyReason::RevokedIssuer));
        assert!(
            p_rev
                .fired_policies
                .contains(&"forbid-revoked-actor".to_owned())
        );

        // Principal equivocating alone MUST trigger forbid-equivocating-actor.
        let p_eq = engine
            .evaluate_with_principal_flags(&base, false, true)
            .expect("deny principal equivocating");
        assert_eq!(p_eq.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            p_eq.receipt.deny_reason,
            Some(DenyReason::EquivocatingActor)
        );
        assert!(
            p_eq.fired_policies
                .contains(&"forbid-equivocating-actor".to_owned())
        );
    }
}
