//! Application-level Cedar 4.15 policy evaluation engine (`DaemonApp` namespace).
//!
//! Decouples user-authored application policies (spend caps, time-of-day windows,
//! transport medium constraints, and multi-signer oracle predicates) from the
//! formally verified `sim-core` cryptographic/protocol admission kernel.
//!
//! Policies are parsed and strictly validated once at load time against
//! [`EMBEDDED_APP_SCHEMA`], and entity/action identifiers are pre-parsed so
//! hot-path evaluation skips redundant schema re-validation.

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use sim_core::{Did, Tier};
use thiserror::Error;

/// Embedded Cedar 4.15 schema for application-level `DaemonApp` authorization rules.
pub const EMBEDDED_APP_SCHEMA: &str = r#"namespace DaemonApp {
  entity Agent = {
    did: Long,
  };
  entity Tool = {
    name: String,
  };
  action "Invoke" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      tier: String,
      toolName: String,
      amountCents: Long,
      hourUtc: Long,
      transportMedium: String,
      oracleFeedId: String,
      oracleVerified: Bool,
      oracleSignerCount: Long,
      oracleValue: Long,
    }
  };
}
"#;

/// Application-layer request attributes projected into `DaemonApp::Action::"Invoke"` context.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPolicyContext {
    pub tool_name: String,
    pub amount_cents: i64,
    pub hour_utc: i64,
    pub transport_medium: String,
    pub oracle_feed_id: String,
    pub oracle_verified: bool,
    pub oracle_signer_count: i64,
    pub oracle_value_i64: i64,
}

/// Errors raised while loading, validating, or evaluating application Cedar policies.
#[derive(Debug, Error)]
pub enum AppPolicyError {
    #[error("I/O error reading application policy file: {0}")]
    Io(#[from] std::io::Error),
    #[error("application Cedar schema parse error: {0}")]
    SchemaParse(String),
    #[error("application Cedar policy parse error: {0}")]
    PolicyParse(String),
    #[error("application Cedar schema validation failed: {0}")]
    ValidationFailed(String),
    #[error("application Cedar evaluation error: {0}")]
    Evaluation(String),
}

/// Result returned by [`AppCedarEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPolicyDecision {
    pub permit: bool,
    pub fired_policies: Vec<String>,
    pub diagnostics: Vec<String>,
}

/// Selects how `DaemonAuthHandler` evaluates authorization policy after cryptographic verification.
#[derive(Debug, Clone)]
pub enum AuthPolicyMode {
    /// Verified `sim-core::evaluate_intent` fast path followed by optional
    /// user-supplied `DaemonApp` Cedar 4.15 policy evaluation.
    FastKernelWithAppCedar(Option<Arc<AppCedarEngine>>),
    /// Full protocol-level `sim-policy::PolicyEngine` Cedar evaluation on every request.
    FullProtocolCedar,
}

impl Default for AuthPolicyMode {
    fn default() -> Self {
        Self::FastKernelWithAppCedar(None)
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

/// Pre-validated Cedar 4.15 policy engine for `DaemonApp` application rules.
#[derive(Debug, Clone)]
pub struct AppCedarEngine {
    schema: Schema,
    policies: PolicySet,
    agent_ty: EntityTypeName,
    tool_ty: EntityTypeName,
    invoke_action: EntityUid,
}

impl AppCedarEngine {
    /// Parse and strictly validate a `.cedar` policy string against [`EMBEDDED_APP_SCHEMA`].
    pub fn from_cedar_str(policy_src: &str) -> Result<Self, AppPolicyError> {
        let (schema, _warnings) = Schema::from_cedarschema_str(EMBEDDED_APP_SCHEMA)
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let policies = PolicySet::from_str(policy_src)
            .map_err(|e| AppPolicyError::PolicyParse(e.to_string()))?;

        let validator = Validator::new(schema.clone());
        let validation = validator.validate(&policies, ValidationMode::Strict);
        if !validation.validation_passed() {
            let errs = validation
                .validation_errors()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(AppPolicyError::ValidationFailed(errs));
        }

        let agent_ty = EntityTypeName::from_str("DaemonApp::Agent")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let tool_ty = EntityTypeName::from_str("DaemonApp::Tool")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let invoke_action = EntityUid::from_str("DaemonApp::Action::\"Invoke\"")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;

        Ok(Self {
            schema,
            policies,
            agent_ty,
            tool_ty,
            invoke_action,
        })
    }

    /// Load, parse, and strictly validate a `.cedar` policy file from disk.
    pub fn from_file(policy_path: &Path) -> Result<Self, AppPolicyError> {
        let policy_src = std::fs::read_to_string(policy_path)?;
        Self::from_cedar_str(&policy_src)
    }

    /// Return the embedded `DaemonApp` Cedar schema.
    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Return the validated Cedar `PolicySet`.
    #[must_use]
    pub const fn policies(&self) -> &PolicySet {
        &self.policies
    }

    /// Evaluate `(invoker, tier, ctx)` against the pre-validated application policy set.
    ///
    /// Passes `None` for the schema on `Entities::from_entities` and `Request::new` because
    /// the policy set was strictly validated against [`EMBEDDED_APP_SCHEMA`] at load time
    /// and all entity and context attributes are constructed with exact schema types.
    pub fn evaluate(
        &self,
        invoker: Did,
        tier: Tier,
        ctx: &AppPolicyContext,
    ) -> Result<AppPolicyDecision, AppPolicyError> {
        let principal_uid = EntityUid::from_type_name_and_id(
            self.agent_ty.clone(),
            EntityId::new(format!("a-{invoker}")),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            self.tool_ty.clone(),
            EntityId::new(ctx.tool_name.clone()),
        );

        // Narrow FFI boundary: `cedar_policy::Entity::new` requires `HashMap` / `HashSet`.
        #[allow(clippy::disallowed_types)]
        let (principal_entity, resource_entity) = {
            use std::collections::{HashMap, HashSet};

            let mut principal_attrs = HashMap::with_capacity(1);
            principal_attrs.insert(
                "did".to_owned(),
                RestrictedExpression::new_long(clamp_i64(invoker)),
            );
            let principal_entity =
                Entity::new(principal_uid.clone(), principal_attrs, HashSet::new())
                    .map_err(|e| AppPolicyError::Evaluation(e.to_string()))?;

            let mut resource_attrs = HashMap::with_capacity(1);
            resource_attrs.insert(
                "name".to_owned(),
                RestrictedExpression::new_string(ctx.tool_name.clone()),
            );
            let resource_entity = Entity::new(resource_uid.clone(), resource_attrs, HashSet::new())
                .map_err(|e| AppPolicyError::Evaluation(e.to_string()))?;

            (principal_entity, resource_entity)
        };

        let entities = Entities::from_entities([principal_entity, resource_entity], None)
            .map_err(|e| AppPolicyError::Evaluation(e.to_string()))?;

        let context = Context::from_pairs([
            (
                "tier".to_owned(),
                RestrictedExpression::new_string(tier.as_str().to_owned()),
            ),
            (
                "toolName".to_owned(),
                RestrictedExpression::new_string(ctx.tool_name.clone()),
            ),
            (
                "amountCents".to_owned(),
                RestrictedExpression::new_long(ctx.amount_cents),
            ),
            (
                "hourUtc".to_owned(),
                RestrictedExpression::new_long(ctx.hour_utc),
            ),
            (
                "transportMedium".to_owned(),
                RestrictedExpression::new_string(ctx.transport_medium.clone()),
            ),
            (
                "oracleFeedId".to_owned(),
                RestrictedExpression::new_string(ctx.oracle_feed_id.clone()),
            ),
            (
                "oracleVerified".to_owned(),
                RestrictedExpression::new_bool(ctx.oracle_verified),
            ),
            (
                "oracleSignerCount".to_owned(),
                RestrictedExpression::new_long(ctx.oracle_signer_count),
            ),
            (
                "oracleValue".to_owned(),
                RestrictedExpression::new_long(ctx.oracle_value_i64),
            ),
        ])
        .map_err(|e| AppPolicyError::Evaluation(e.to_string()))?;

        let request = Request::new(
            principal_uid,
            self.invoke_action.clone(),
            resource_uid,
            context,
            None,
        )
        .map_err(|e| AppPolicyError::Evaluation(e.to_string()))?;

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

        Ok(AppPolicyDecision {
            permit: matches!(response.decision(), CedarDecision::Allow),
            fired_policies,
            diagnostics,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_cap_policy_enforces_limit() {
        let policy = r#"
@id("permit-payments")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "payments.transfer" &&
  context.amountCents > 0
};

@id("forbid-over-spend-cap")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.amountCents > 50000
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid spend cap policy");

        let ok_ctx = AppPolicyContext {
            tool_name: "payments.transfer".to_owned(),
            amount_cents: 25_000,
            hour_utc: 14,
            transport_medium: "lan".to_owned(),
            ..AppPolicyContext::default()
        };
        let ok_dec = engine.evaluate(42, Tier::High, &ok_ctx).expect("eval ok");
        assert!(ok_dec.permit);
        assert_eq!(ok_dec.fired_policies, vec!["permit-payments".to_owned()]);
        assert!(ok_dec.diagnostics.is_empty());

        let over_ctx = AppPolicyContext {
            amount_cents: 75_000,
            ..ok_ctx
        };
        let deny_dec = engine
            .evaluate(42, Tier::High, &over_ctx)
            .expect("eval over cap");
        assert!(!deny_dec.permit);
        assert_eq!(
            deny_dec.fired_policies,
            vec!["forbid-over-spend-cap".to_owned()]
        );
    }

    #[test]
    fn time_of_day_window_policy_permits_and_forbids() {
        let policy = r#"
@id("permit-business-hours")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.hourUtc >= 9 && context.hourUtc < 17
};

@id("forbid-off-hours-high-tier")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.tier == "High" && (context.hourUtc < 9 || context.hourUtc >= 17)
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid window policy");

        let in_window = AppPolicyContext {
            tool_name: "vault.sign".to_owned(),
            hour_utc: 12,
            ..AppPolicyContext::default()
        };
        let permit_dec = engine
            .evaluate(7, Tier::High, &in_window)
            .expect("eval in window");
        assert!(permit_dec.permit);
        assert_eq!(
            permit_dec.fired_policies,
            vec!["permit-business-hours".to_owned()]
        );

        let after_hours = AppPolicyContext {
            hour_utc: 22,
            ..in_window
        };
        let deny_dec = engine
            .evaluate(7, Tier::High, &after_hours)
            .expect("eval after hours");
        assert!(!deny_dec.permit);
        assert_eq!(
            deny_dec.fired_policies,
            vec!["forbid-off-hours-high-tier".to_owned()]
        );
    }

    #[test]
    fn oracle_verified_rule_requires_quorum_and_threshold() {
        let policy = r#"
@id("permit-oracle-gated-trade")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "treasury.rebalance" &&
  context.oracleFeedId == "btc-usd-spot" &&
  context.oracleVerified &&
  context.oracleSignerCount >= 3 &&
  context.oracleValue >= 100000
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid oracle policy");

        let valid_oracle = AppPolicyContext {
            tool_name: "treasury.rebalance".to_owned(),
            oracle_feed_id: "btc-usd-spot".to_owned(),
            oracle_verified: true,
            oracle_signer_count: 3,
            oracle_value_i64: 105_000,
            ..AppPolicyContext::default()
        };
        let ok_dec = engine
            .evaluate(100, Tier::High, &valid_oracle)
            .expect("eval valid oracle");
        assert!(ok_dec.permit);
        assert_eq!(
            ok_dec.fired_policies,
            vec!["permit-oracle-gated-trade".to_owned()]
        );

        let unverified_oracle = AppPolicyContext {
            oracle_verified: false,
            ..valid_oracle.clone()
        };
        assert!(
            !engine
                .evaluate(100, Tier::High, &unverified_oracle)
                .expect("eval unverified")
                .permit
        );

        let low_quorum = AppPolicyContext {
            oracle_signer_count: 2,
            ..valid_oracle
        };
        assert!(
            !engine
                .evaluate(100, Tier::High, &low_quorum)
                .expect("eval low quorum")
                .permit
        );
    }

    #[test]
    fn strict_validation_rejects_unknown_attribute() {
        let bad_policy = r#"
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.nonExistentField == true
};
"#;
        let err = AppCedarEngine::from_cedar_str(bad_policy)
            .expect_err("unknown context attribute must fail strict validation");
        assert!(matches!(err, AppPolicyError::ValidationFailed(_)));
    }
}
