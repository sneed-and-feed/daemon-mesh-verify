//! `sim-policy` — Frozen Phase 0 Cedar 4.15 policy engine interface & receipt types.
//!
//! Phase 1 (`rust-core-policy`) will expand `policies/daemon.cedar`, add full
//! `PolicySummary` -> Cedar request/entity mapping, exhaustive truth-table tests,
//! and `symcc` SMT policy invariants behind `--features symcc`.

use std::path::Path;
use std::str::FromStr;

use cedar_policy::{Authorizer, PolicySet, Schema, ValidationMode, Validator};
use serde::{Deserialize, Serialize};
use sim_core::{DecisionKind, DenyReason, Did, PolicyReceipt, Tier, Timestamp};
use thiserror::Error;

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

/// Validated `cedar-policy` 4.15 policy evaluation engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    schema: Schema,
    policies: PolicySet,
}

impl PolicyEngine {
    /// Load and validate a Cedar schema and policy set from string slices.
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

    /// Phase 0 evaluation stub returning a structured `CedarPolicyReceipt`.
    /// Phase 1 (`rust-core-policy`) replaces this with full `Authorizer::is_authorized`
    /// evaluation over `DaemonMesh::Daemon`, `DaemonMesh::Action`, and `Context`.
    pub fn evaluate(&self, summary: &PolicySummary) -> Result<CedarPolicyReceipt, PolicyError> {
        let _authorizer = Authorizer::new();
        let (decision, deny_reason) = match summary.kernel_deny_reason {
            Some(reason) => (DecisionKind::Deny, Some(reason)),
            None => (DecisionKind::Permit, None),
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
            fired_policies: Vec::new(),
            diagnostics: Vec::new(),
        })
    }
}

#[cfg(feature = "symcc")]
pub mod symcc_support {
    //! Feature-gated `cedar-policy-symcc` verification entry point.
    //! Confirming crate linkage and compatibility during Phase 0.
    pub use cedar_policy_symcc;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase0_schema_and_policy_validate_strictly() {
        let schema_src = include_str!("../../../policies/daemon.cedarschema");
        let policy_src = include_str!("../../../policies/daemon.cedar");
        let engine = PolicyEngine::from_str_pair(schema_src, policy_src)
            .expect("Phase 0 Cedar schema and policy stub must pass strict validation");
        assert!(engine.policies().policies().count() >= 2);
    }
}
