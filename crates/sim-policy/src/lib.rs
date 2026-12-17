//! `sim-policy` — Validated Cedar 4.15 policy evaluation engine with shrunk TCB
//! and 1:1 canonical `DenyReason` parity against Lean 4 `DaemonSpec.PolicyKernel`
//! and Rust `sim-core`.

#![forbid(unsafe_code)]

use std::path::Path;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use sim_core::{
    DecisionKind, DenyReason, Did, DistanceCm, IntentRequest, NodeState, PolicyReceipt, Tier,
    Timestamp, VerifyOracle, admit, causal_anchor_resolved, chain_structural_sigs_and_scope_valid,
    presence_key_enrolled, presence_sig_valid, qualified_witness_dids, witness_sig_valid,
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

/// Raw numeric & structural evidence mapped 1:1 into `policies/daemon.cedarschema`
/// `DaemonMesh` context attributes so Cedar directly enforces all numeric bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySummary {
    pub request_id: u64,
    pub invoker: Did,
    pub target_resource_id: u64,
    pub tier: Tier,
    pub now_sec: Timestamp,
    pub local_clock_sec: Timestamp,
    pub min_chain_expiry: Timestamp,
    pub max_chain_not_before: Timestamp,
    pub chain_depth: u64,
    pub max_depth: u64,
    pub chain_sigs_and_scope_valid: bool,
    pub has_revoked_actor_or_cid: bool,
    pub has_equivocator: bool,
    pub causal_anchored: bool,
    pub distinct_verified_witnesses: u64,
    pub quorum_k: u64,
    pub max_witness_distance_cm: DistanceCm,
    pub radius_cm: DistanceCm,
    /// Signed age (`now - w.timestamp`); negative iff any witness carries a future timestamp.
    pub oldest_witness_age_sec: i64,
    pub max_witness_age_sec: Timestamp,
    pub presence_present: bool,
    pub presence_key_enrolled: bool,
    pub presence_challenge_bound: bool,
    pub presence_sig_valid: bool,
    pub presence_user_verified: bool,
    pub presence_attested_at: Timestamp,
    pub max_presence_age_sec: Timestamp,
    pub root_epoch: u64,
    pub manifest_epoch: u64,
    pub intent_root_epoch: u64,
    pub root_equivocated: bool,
    pub recovery_pending: bool,
    pub recovery_delay_epochs: u64,
    /// Signed checkpoint epochs elapsed since `recovery_start_epoch`; negative if
    /// `current_checkpoint_epoch < recovery_start_epoch`.
    pub epochs_since_recovery_start: i64,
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

#[inline]
const fn clamp_i64(v: u64) -> i64 {
    if v > i64::MAX as u64 {
        i64::MAX
    } else {
        v as i64
    }
}

/// Clamp `(lhs, rhs)` into non-negative `i64` values while strictly preserving
/// `lhs <= rhs`, `lhs >= 1`, and `rhs >= 1` across the entire `u64` domain.
#[inline]
const fn clamp_ordered_pair(lhs: u64, rhs: u64) -> (i64, i64) {
    let mut a = clamp_i64(lhs);
    let mut b = clamp_i64(rhs);
    if lhs < rhs && a >= b {
        a = b - 1;
    } else if lhs > rhs && a <= b {
        b = a - 1;
    }
    (a, b)
}

/// Clamp `(not_before, now, expiry)` into non-negative `i64` values while strictly
/// preserving `not_before <= now` and `now <= expiry` across the full `u64` domain.
#[inline]
const fn clamp_validity_window(not_before: u64, now: u64, expiry: u64) -> (i64, i64, i64) {
    let max_i = i64::MAX as u64;
    if not_before <= max_i && now <= max_i && expiry <= max_i {
        return (not_before as i64, now as i64, expiry as i64);
    }
    let now_i = 1_000_000_i64;
    let nb_i = if not_before <= now {
        now_i - 1
    } else {
        now_i + 1
    };
    let exp_i = if now <= expiry { now_i + 1 } else { now_i - 1 };
    (nb_i, now_i, exp_i)
}

/// Clamp `(attested_at, local_clock, max_age)` into non-negative `i64` values while strictly
/// preserving `attested_at <= local_clock` and `local_clock - attested_at <= max_age`.
#[inline]
const fn clamp_presence_window(
    attested_at: u64,
    local_clock: u64,
    max_age: u64,
) -> (i64, i64, i64) {
    let max_i = i64::MAX as u64;
    if attested_at <= max_i && local_clock <= max_i && max_age <= max_i {
        return (attested_at as i64, local_clock as i64, max_age as i64);
    }
    let clock_i = 1_000_000_i64;
    if attested_at > local_clock {
        return (clock_i + 1, clock_i, clamp_i64(max_age));
    }
    let age = local_clock - attested_at;
    let (age_i, max_age_i) = clamp_ordered_pair(age, max_age);
    if age_i <= clock_i {
        (clock_i - age_i, clock_i, max_age_i)
    } else {
        (0, age_i, max_age_i)
    }
}

/// Clamp `(root_epoch, manifest_epoch, intent_root_epoch)` into non-negative `i64` values while
/// strictly preserving `<`, `==`, and `>` relative to `root_epoch` across the full `u64` domain.
#[inline]
const fn clamp_root_epochs(
    root_epoch: u64,
    manifest_epoch: u64,
    intent_root_epoch: u64,
) -> (i64, i64, i64) {
    let max_i = i64::MAX as u64;
    if root_epoch <= max_i && manifest_epoch <= max_i && intent_root_epoch <= max_i {
        return (
            root_epoch as i64,
            manifest_epoch as i64,
            intent_root_epoch as i64,
        );
    }
    let root_i = 1_000_000_i64;
    let man_i = if manifest_epoch < root_epoch {
        root_i - 1
    } else if manifest_epoch > root_epoch {
        root_i + 1
    } else {
        root_i
    };
    let int_i = if intent_root_epoch < root_epoch {
        root_i - 1
    } else if intent_root_epoch > root_epoch {
        root_i + 1
    } else {
        root_i
    };
    (root_i, man_i, int_i)
}

/// Map a concrete `(oracle, state, request)` tuple from `sim-core` into raw numeric &
/// structural `PolicySummary` evidence preserving 100% biconditional equivalence with
/// `PolicyKernel.lean`.
#[must_use]
pub fn summarize_intent<O: VerifyOracle + ?Sized>(
    oracle: &O,
    st: &NodeState,
    req: &IntentRequest,
    target_resource_id: u64,
) -> PolicySummary {
    let kernel_decision = admit(oracle, st, req);
    let causal_anchored = causal_anchor_resolved(st, req);
    let distinct_verified_witnesses = req.causal_anchor.map_or(0, |h| {
        qualified_witness_dids(oracle, st, req.invoker, h, req.now, &req.witnesses).len() as u64
    });

    let chain_struct_ok =
        chain_structural_sigs_and_scope_valid(oracle, &req.chain, req.invoker, &req.required_scope);
    let max_chain_not_before = req.chain.iter().map(|d| d.not_before).max().unwrap_or(0);
    let min_chain_expiry = req.chain.iter().map(|d| d.expiry).min().unwrap_or(0);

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
    let (
        witness_bad_sig,
        witness_revoked,
        witness_equivocator,
        max_witness_distance_cm,
        oldest_witness_age_sec,
    ) = if req.tier == Tier::High {
        let bad_sig = req.witnesses.iter().any(|w| !witness_sig_valid(oracle, w));
        let rev = req
            .witnesses
            .iter()
            .any(|w| st.revoked_dids.contains(&w.witness));
        let eq = req
            .witnesses
            .iter()
            .any(|w| st.equivocators.contains(&w.witness));
        let max_dist = req
            .witnesses
            .iter()
            .map(|w| w.distance_cm)
            .max()
            .unwrap_or(0);
        let oldest_age = if req.witnesses.is_empty() {
            0
        } else if let Some(max_future) = req
            .witnesses
            .iter()
            .filter(|w| w.timestamp > req.now)
            .map(|w| w.timestamp - req.now)
            .max()
        {
            -clamp_i64(max_future).max(1)
        } else {
            let max_age = req
                .witnesses
                .iter()
                .map(|w| req.now - w.timestamp)
                .max()
                .unwrap_or(0);
            let (age_i, _) = clamp_ordered_pair(max_age, st.max_witness_age_sec);
            age_i
        };
        (bad_sig, rev, eq, max_dist, oldest_age)
    } else {
        (false, false, false, 0, 0)
    };

    let (
        presence_present,
        presence_key_enrolled_flag,
        presence_challenge_bound,
        presence_sig_ok,
        presence_user_verified,
        presence_attested_at,
    ) = match req.presence.as_ref() {
        Some(a) => (
            true,
            presence_key_enrolled(st, a),
            a.challenge_hash == req.intent_challenge_hash && a.subject == req.invoker,
            presence_sig_valid(oracle, a),
            a.user_verified,
            a.attested_at,
        ),
        None => (false, false, false, false, false, 0),
    };

    let has_revoked_actor_or_cid = chain_revoked_cid || chain_revoked_issuer || witness_revoked;
    let has_equivocator = chain_equivocator || witness_equivocator;
    let chain_sigs_and_scope_valid = chain_struct_ok && !witness_bad_sig;

    let epochs_since_recovery_start = match st
        .current_checkpoint_epoch
        .checked_sub(st.recovery_start_epoch)
    {
        None => -clamp_i64(st.recovery_start_epoch - st.current_checkpoint_epoch).max(1),
        Some(elapsed) => {
            let (elapsed_i, _) = clamp_ordered_pair(elapsed, st.recovery_delay_epochs);
            elapsed_i
        }
    };

    PolicySummary {
        request_id: req.request_id,
        invoker: req.invoker,
        target_resource_id,
        tier: req.tier,
        now_sec: req.now,
        local_clock_sec: st.local_clock,
        min_chain_expiry,
        max_chain_not_before,
        chain_depth: req.chain.len() as u64,
        max_depth: st.max_chain_depth,
        chain_sigs_and_scope_valid,
        has_revoked_actor_or_cid,
        has_equivocator,
        causal_anchored,
        distinct_verified_witnesses,
        quorum_k: st.quorum_k,
        max_witness_distance_cm,
        radius_cm: st.radius_cm,
        oldest_witness_age_sec,
        max_witness_age_sec: st.max_witness_age_sec,
        presence_present,
        presence_key_enrolled: presence_key_enrolled_flag,
        presence_challenge_bound,
        presence_sig_valid: presence_sig_ok,
        presence_user_verified,
        presence_attested_at,
        max_presence_age_sec: st.max_presence_age_sec,
        root_epoch: st.active_root_epoch,
        manifest_epoch: req.manifest_epoch,
        intent_root_epoch: req.intent_root_epoch,
        root_equivocated: st.root_equivocated,
        recovery_pending: st.recovery_pending,
        recovery_delay_epochs: st.recovery_delay_epochs,
        epochs_since_recovery_start,
        policy_forbid_flag: req.policy_forbid_flag,
        kernel_deny_reason: kernel_decision.deny_reason(),
    }
}

/// Derive the canonical `DenyReason` purely from raw `PolicySummary` attributes
/// following `PolicyKernel.lean`'s exact precedence order (1 -> 15).
#[must_use]
pub const fn canonical_abstract_deny_reason(
    summary: &PolicySummary,
    principal_revoked: bool,
    principal_equivocating: bool,
) -> Option<DenyReason> {
    let any_revoked = principal_revoked || summary.has_revoked_actor_or_cid;
    let any_equivocator = principal_equivocating || summary.has_equivocator;

    if summary.chain_depth < 1 {
        return Some(DenyReason::EmptyOrMalformedChain);
    }
    if summary.max_depth < 1 || summary.chain_depth > summary.max_depth {
        return Some(DenyReason::ChainDepthExceeded);
    }
    if !summary.chain_sigs_and_scope_valid {
        return Some(DenyReason::InvalidSignature);
    }
    if any_revoked {
        return Some(DenyReason::RevokedIssuer);
    }
    if any_equivocator {
        return Some(DenyReason::EquivocatingActor);
    }
    if summary.now_sec < summary.max_chain_not_before {
        return Some(DenyReason::NotYetValid);
    }
    if summary.now_sec > summary.min_chain_expiry {
        return Some(DenyReason::ExpiredDelegation);
    }

    let root_check = if summary.manifest_epoch < summary.root_epoch {
        Some(DenyReason::RootEpochRollback)
    } else if summary.manifest_epoch > summary.root_epoch {
        Some(DenyReason::StaleRootManifest)
    } else {
        match summary.tier {
            Tier::High => {
                if summary.root_equivocated {
                    Some(DenyReason::RootEquivocation)
                } else if summary.recovery_pending
                    && (summary.epochs_since_recovery_start < 0
                        || (summary.epochs_since_recovery_start as u64)
                            < summary.recovery_delay_epochs)
                {
                    Some(DenyReason::RecoveryPending)
                } else if summary.intent_root_epoch != summary.root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
            Tier::Low | Tier::Medium => {
                if summary.intent_root_epoch > summary.root_epoch {
                    Some(DenyReason::StaleRootManifest)
                } else {
                    None
                }
            }
        }
    };

    match summary.tier {
        Tier::Low => {
            if let Some(r) = root_check {
                Some(r)
            } else if summary.policy_forbid_flag {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            }
        }
        Tier::Medium => {
            if !summary.causal_anchored {
                Some(DenyReason::MissingCausalAnchor)
            } else if let Some(r) = root_check {
                Some(r)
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
            } else if summary.max_witness_distance_cm > summary.radius_cm {
                Some(DenyReason::WitnessOutOfRange)
            } else if summary.oldest_witness_age_sec < 0
                || (summary.oldest_witness_age_sec as u64) > summary.max_witness_age_sec
            {
                Some(DenyReason::WitnessStale)
            } else if summary.distinct_verified_witnesses < summary.quorum_k {
                Some(DenyReason::InsufficientWitnessQuorum)
            } else if !summary.presence_present {
                Some(DenyReason::MissingUserPresence)
            } else if !summary.presence_key_enrolled
                || !summary.presence_challenge_bound
                || !summary.presence_sig_valid
                || !summary.presence_user_verified
            {
                Some(DenyReason::InvalidUserPresence)
            } else if summary.presence_attested_at > summary.local_clock_sec
                || (summary.local_clock_sec - summary.presence_attested_at)
                    > summary.max_presence_age_sec
            {
                Some(DenyReason::StaleUserPresence)
            } else if let Some(r) = root_check {
                Some(r)
            } else if summary.policy_forbid_flag {
                Some(DenyReason::PolicyForbid)
            } else {
                None
            }
        }
    }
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
        self.evaluate_with_principal_flags(
            summary,
            summary.has_revoked_actor_or_cid,
            summary.has_equivocator,
        )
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

        let (max_nb_i64, now_i64, min_exp_i64) = clamp_validity_window(
            summary.max_chain_not_before,
            summary.now_sec,
            summary.min_chain_expiry,
        );
        let (chain_depth_i64, max_depth_i64) =
            clamp_ordered_pair(summary.chain_depth, summary.max_depth);
        let (quorum_k_i64, distinct_wit_i64) =
            clamp_ordered_pair(summary.quorum_k, summary.distinct_verified_witnesses);
        let (max_dist_i64, radius_i64) =
            clamp_ordered_pair(summary.max_witness_distance_cm, summary.radius_cm);
        let (oldest_age_i64, max_wit_age_i64) = if summary.oldest_witness_age_sec < 0 {
            (
                summary.oldest_witness_age_sec,
                clamp_i64(summary.max_witness_age_sec),
            )
        } else {
            clamp_ordered_pair(
                summary.oldest_witness_age_sec as u64,
                summary.max_witness_age_sec,
            )
        };
        let (pres_att_i64, local_clock_i64, max_pres_age_i64) = clamp_presence_window(
            summary.presence_attested_at,
            summary.local_clock_sec,
            summary.max_presence_age_sec,
        );
        let (root_ep_i64, man_ep_i64, intent_root_ep_i64) = clamp_root_epochs(
            summary.root_epoch,
            summary.manifest_epoch,
            summary.intent_root_epoch,
        );
        let (epochs_since_rec_i64, rec_delay_i64) = if summary.epochs_since_recovery_start < 0 {
            (
                summary.epochs_since_recovery_start,
                clamp_i64(summary.recovery_delay_epochs),
            )
        } else {
            clamp_ordered_pair(
                summary.epochs_since_recovery_start as u64,
                summary.recovery_delay_epochs,
            )
        };

        let context = Context::from_pairs([
            ("nowSec".to_owned(), RestrictedExpression::new_long(now_i64)),
            (
                "localClockSec".to_owned(),
                RestrictedExpression::new_long(local_clock_i64),
            ),
            (
                "minChainExpiry".to_owned(),
                RestrictedExpression::new_long(min_exp_i64),
            ),
            (
                "maxChainNotBefore".to_owned(),
                RestrictedExpression::new_long(max_nb_i64),
            ),
            (
                "chainDepth".to_owned(),
                RestrictedExpression::new_long(chain_depth_i64),
            ),
            (
                "maxDepth".to_owned(),
                RestrictedExpression::new_long(max_depth_i64),
            ),
            (
                "chainSigsAndScopeValid".to_owned(),
                RestrictedExpression::new_bool(summary.chain_sigs_and_scope_valid),
            ),
            (
                "hasRevokedActorOrCid".to_owned(),
                RestrictedExpression::new_bool(summary.has_revoked_actor_or_cid),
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
                "distinctVerifiedWitnesses".to_owned(),
                RestrictedExpression::new_long(distinct_wit_i64),
            ),
            (
                "quorumK".to_owned(),
                RestrictedExpression::new_long(quorum_k_i64),
            ),
            (
                "maxWitnessDistanceCm".to_owned(),
                RestrictedExpression::new_long(max_dist_i64),
            ),
            (
                "radiusCm".to_owned(),
                RestrictedExpression::new_long(radius_i64),
            ),
            (
                "oldestWitnessAgeSec".to_owned(),
                RestrictedExpression::new_long(oldest_age_i64),
            ),
            (
                "maxWitnessAgeSec".to_owned(),
                RestrictedExpression::new_long(max_wit_age_i64),
            ),
            (
                "presencePresent".to_owned(),
                RestrictedExpression::new_bool(summary.presence_present),
            ),
            (
                "presenceKeyEnrolled".to_owned(),
                RestrictedExpression::new_bool(summary.presence_key_enrolled),
            ),
            (
                "presenceChallengeBound".to_owned(),
                RestrictedExpression::new_bool(summary.presence_challenge_bound),
            ),
            (
                "presenceSigValid".to_owned(),
                RestrictedExpression::new_bool(summary.presence_sig_valid),
            ),
            (
                "presenceUserVerified".to_owned(),
                RestrictedExpression::new_bool(summary.presence_user_verified),
            ),
            (
                "presenceAttestedAt".to_owned(),
                RestrictedExpression::new_long(pres_att_i64),
            ),
            (
                "maxPresenceAgeSec".to_owned(),
                RestrictedExpression::new_long(max_pres_age_i64),
            ),
            (
                "rootEpoch".to_owned(),
                RestrictedExpression::new_long(root_ep_i64),
            ),
            (
                "manifestEpoch".to_owned(),
                RestrictedExpression::new_long(man_ep_i64),
            ),
            (
                "intentRootEpoch".to_owned(),
                RestrictedExpression::new_long(intent_root_ep_i64),
            ),
            (
                "rootEquivocated".to_owned(),
                RestrictedExpression::new_bool(summary.root_equivocated),
            ),
            (
                "recoveryPending".to_owned(),
                RestrictedExpression::new_bool(summary.recovery_pending),
            ),
            (
                "recoveryDelayEpochs".to_owned(),
                RestrictedExpression::new_long(rec_delay_i64),
            ),
            (
                "epochsSinceRecoveryStart".to_owned(),
                RestrictedExpression::new_long(epochs_since_rec_i64),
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
                evaluated_at: summary.now_sec,
                verified_witness_count: summary.distinct_verified_witnesses,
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

    fn valid_high_summary() -> PolicySummary {
        PolicySummary {
            request_id: 1,
            invoker: 7,
            target_resource_id: 99,
            tier: Tier::High,
            now_sec: 100,
            local_clock_sec: 100,
            min_chain_expiry: 200,
            max_chain_not_before: 50,
            chain_depth: 2,
            max_depth: 5,
            chain_sigs_and_scope_valid: true,
            has_revoked_actor_or_cid: false,
            has_equivocator: false,
            causal_anchored: true,
            distinct_verified_witnesses: 2,
            quorum_k: 2,
            max_witness_distance_cm: 180,
            radius_cm: 300,
            oldest_witness_age_sec: 10,
            max_witness_age_sec: 60,
            presence_present: true,
            presence_key_enrolled: true,
            presence_challenge_bound: true,
            presence_sig_valid: true,
            presence_user_verified: true,
            presence_attested_at: 95,
            max_presence_age_sec: 60,
            root_epoch: 2,
            manifest_epoch: 2,
            intent_root_epoch: 2,
            root_equivocated: false,
            recovery_pending: false,
            recovery_delay_epochs: 72,
            epochs_since_recovery_start: 0,
            policy_forbid_flag: false,
            kernel_deny_reason: None,
        }
    }

    #[test]
    fn schema_and_policy_validate_strictly() {
        let engine = PolicyEngine::default_embedded()
            .expect("Cedar schema and policy set must pass strict validation");
        assert_eq!(engine.policies().policies().count(), 19);
    }

    #[test]
    fn principal_flags_and_numeric_forbids_trigger_independently() {
        let engine = PolicyEngine::default_embedded().expect("engine");
        let base = valid_high_summary();

        let ok = engine.evaluate(&base).expect("allow");
        assert_eq!(ok.receipt.decision, DecisionKind::Permit);
        assert_eq!(ok.receipt.deny_reason, None);
        assert_eq!(ok.fired_policies, vec!["permit-high".to_owned()]);
        assert!(ok.to_json_string().is_ok());

        // Principal revoked alone MUST trigger forbid-revoked-actor-or-cid.
        let p_rev = engine
            .evaluate_with_principal_flags(&base, true, false)
            .expect("deny principal revoked");
        assert_eq!(p_rev.receipt.decision, DecisionKind::Deny);
        assert_eq!(p_rev.receipt.deny_reason, Some(DenyReason::RevokedIssuer));
        assert!(
            p_rev
                .fired_policies
                .contains(&"forbid-revoked-actor-or-cid".to_owned())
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

        // Stale presence arithmetic checked directly inside Cedar.
        let stale = PolicySummary {
            presence_attested_at: 39,
            ..base
        };
        let p_stale = engine.evaluate(&stale).expect("deny stale presence");
        assert_eq!(p_stale.receipt.decision, DecisionKind::Deny);
        assert_eq!(
            p_stale.receipt.deny_reason,
            Some(DenyReason::StaleUserPresence)
        );
        assert!(
            p_stale
                .fired_policies
                .contains(&"forbid-high-stale-presence".to_owned())
        );
    }
}
