//! Application-level Cedar 4.15 policy evaluation engine (`DaemonApp` namespace).
//!
//! Decouples user-authored application policies (spend caps, time-of-day windows,
//! transport medium constraints, and multi-signer oracle predicates) from the
//! formally verified `sim-core` cryptographic/protocol admission kernel.
//!
//! Policies are parsed and strictly validated once at load time against
//! [`EMBEDDED_APP_SCHEMA`], and entity/action identifiers are pre-parsed so
//! hot-path evaluation skips redundant schema re-validation.

use std::collections::BTreeSet;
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

/// Embedded Cedar 4.15 schema for application-level `DaemonApp` authorization rules,
/// including Reference Monitor Invariants I1–I4 attributes (interface commitment pinning,
/// conservative capability lattice hints, session confinement/budget accounting, and
/// deterministic structural argument projections).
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
      serverId: String,
      interfaceCid: String,
      readOnlyHint: Bool,
      destructiveHint: Bool,
      idempotentHint: Bool,
      openWorldHint: Bool,
      sessionCallCount: Long,
      sessionSpendCents: Long,
      sessionTainted: Bool,
      argPaths: Set<String>,
      argHosts: Set<String>,
      argKeys: Set<String>,
      argValues: Set<String>,
      argMinInt: Long,
      argMaxInt: Long,
      besovPeakQ16: Long,
      cascadeChiralityQ16: Long,
    }
  };
}
"#;

#[inline]
const fn default_conservative_true() -> bool {
    true
}

/// Application-layer request attributes projected into `DaemonApp::Action::"Invoke"` context.
///
/// Unspecified capability hints default to the maximally conservative lattice element
/// (Invariant I2 Total Conservatism): `read_only_hint = false`, `destructive_hint = true`,
/// `idempotent_hint = false`, `open_world_hint = true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub server_id: String,
    #[serde(default)]
    pub interface_cid: String,
    #[serde(default)]
    pub read_only_hint: bool,
    #[serde(default = "default_conservative_true")]
    pub destructive_hint: bool,
    #[serde(default)]
    pub idempotent_hint: bool,
    #[serde(default = "default_conservative_true")]
    pub open_world_hint: bool,
    #[serde(default)]
    pub session_call_count: i64,
    #[serde(default)]
    pub session_spend_cents: i64,
    #[serde(default)]
    pub session_tainted: bool,
    #[serde(default)]
    pub arg_paths: Vec<String>,
    #[serde(default)]
    pub arg_hosts: Vec<String>,
    #[serde(default)]
    pub arg_keys: Vec<String>,
    #[serde(default)]
    pub arg_values: Vec<String>,
    #[serde(default)]
    pub arg_min_int: i64,
    #[serde(default)]
    pub arg_max_int: i64,
    #[serde(default)]
    pub besov_peak_q16: i64,
    #[serde(default)]
    pub cascade_chirality_q16: i64,
}

impl Default for AppPolicyContext {
    fn default() -> Self {
        Self {
            tool_name: String::new(),
            amount_cents: 0,
            hour_utc: 0,
            transport_medium: String::new(),
            oracle_feed_id: String::new(),
            oracle_verified: false,
            oracle_signer_count: 0,
            oracle_value_i64: 0,
            server_id: String::new(),
            interface_cid: String::new(),
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: false,
            open_world_hint: true,
            session_call_count: 0,
            session_spend_cents: 0,
            session_tainted: false,
            arg_paths: Vec::new(),
            arg_hosts: Vec::new(),
            arg_keys: Vec::new(),
            arg_values: Vec::new(),
            arg_min_int: 0,
            arg_max_int: 0,
            besov_peak_q16: 0,
            cascade_chirality_q16: 0,
        }
    }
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

/// Deterministically project a string slice into a deduplicated Cedar `Set<String>` expression.
fn deterministic_string_set(values: &[String]) -> RestrictedExpression {
    let deduped: BTreeSet<&str> = values.iter().map(String::as_str).collect();
    RestrictedExpression::new_set(
        deduped
            .into_iter()
            .map(|s| RestrictedExpression::new_string(s.to_owned())),
    )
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

    /// Strictly validate a `.cedar` policy string against [`EMBEDDED_APP_SCHEMA`].
    pub fn check_schema_valid(policy_src: &str) -> Result<(), AppPolicyError> {
        Self::from_cedar_str(policy_src).map(|_| ())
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
            (
                "serverId".to_owned(),
                RestrictedExpression::new_string(ctx.server_id.clone()),
            ),
            (
                "interfaceCid".to_owned(),
                RestrictedExpression::new_string(ctx.interface_cid.clone()),
            ),
            (
                "readOnlyHint".to_owned(),
                RestrictedExpression::new_bool(ctx.read_only_hint),
            ),
            (
                "destructiveHint".to_owned(),
                RestrictedExpression::new_bool(ctx.destructive_hint),
            ),
            (
                "idempotentHint".to_owned(),
                RestrictedExpression::new_bool(ctx.idempotent_hint),
            ),
            (
                "openWorldHint".to_owned(),
                RestrictedExpression::new_bool(ctx.open_world_hint),
            ),
            (
                "sessionCallCount".to_owned(),
                RestrictedExpression::new_long(ctx.session_call_count),
            ),
            (
                "sessionSpendCents".to_owned(),
                RestrictedExpression::new_long(ctx.session_spend_cents),
            ),
            (
                "sessionTainted".to_owned(),
                RestrictedExpression::new_bool(ctx.session_tainted),
            ),
            (
                "argPaths".to_owned(),
                deterministic_string_set(&ctx.arg_paths),
            ),
            (
                "argHosts".to_owned(),
                deterministic_string_set(&ctx.arg_hosts),
            ),
            (
                "argKeys".to_owned(),
                deterministic_string_set(&ctx.arg_keys),
            ),
            (
                "argValues".to_owned(),
                deterministic_string_set(&ctx.arg_values),
            ),
            (
                "argMinInt".to_owned(),
                RestrictedExpression::new_long(ctx.arg_min_int),
            ),
            (
                "argMaxInt".to_owned(),
                RestrictedExpression::new_long(ctx.arg_max_int),
            ),
            (
                "besovPeakQ16".to_owned(),
                RestrictedExpression::new_long(ctx.besov_peak_q16),
            ),
            (
                "cascadeChiralityQ16".to_owned(),
                RestrictedExpression::new_long(ctx.cascade_chirality_q16),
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

#[cfg(feature = "symcc")]
pub mod symcc_refinement {
    //! Feature-gated `cedar-policy-symcc` SMT monotonic policy refinement verifier.
    //!
    //! Checks whether a delegated child `DaemonApp` policy set strictly implies its parent
    //! policy set (`child => parent`), ensuring monotonic privilege narrowing across
    //! all well-typed `DaemonApp::Action::"Invoke"` requests.

    use std::future::Future;
    use std::str::FromStr;

    use cedar_policy::{EntityTypeName, EntityUid, RequestEnv, Schema, ValidationMode, Validator};
    use serde::{Deserialize, Serialize};

    pub use cedar_policy_symcc;
    pub use cedar_policy_symcc::solver::LocalSolver;
    pub use cedar_policy_symcc::{
        CedarSymCompiler, CompiledPolicy, CompiledPolicySet, CompiledSchema, SymEnv,
    };

    use super::{AppCedarEngine, AppPolicyError, EMBEDDED_APP_SCHEMA};

    /// Outcome of verifying monotonic policy refinement (`child => parent`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum RefinementVerdict {
        /// Every well-typed request permitted by `child` is also permitted by `parent`.
        MonotonicNarrowing,
        /// At least one well-typed request is permitted by `child` but denied by `parent`.
        WideningDetected,
        /// Both policies and the symbolic environment compiled cleanly, but `cvc5` is unavailable.
        SolverUnavailable,
    }

    fn invoke_request_env() -> Result<RequestEnv, AppPolicyError> {
        let principal = EntityTypeName::from_str("DaemonApp::Agent")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let resource = EntityTypeName::from_str("DaemonApp::Tool")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let action = EntityUid::from_str("DaemonApp::Action::\"Invoke\"")
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        Ok(RequestEnv::new(principal, action, resource))
    }

    /// Build the symbolic [`SymEnv`] for `DaemonApp::Action::"Invoke"` from [`EMBEDDED_APP_SCHEMA`].
    ///
    /// Executes purely in-process without spawning `cvc5`, verifying schema compatibility with
    /// `cedar-policy-symcc` even when no external solver binary is present.
    pub fn app_request_env() -> Result<SymEnv, AppPolicyError> {
        let (schema, _warnings) = Schema::from_cedarschema_str(EMBEDDED_APP_SCHEMA)
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let req_env = invoke_request_env()?;
        SymEnv::new(&schema, &req_env).map_err(|e| AppPolicyError::SchemaParse(e.to_string()))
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
    ///
    /// If called from within an active Tokio runtime, runs on a dedicated OS thread so nested
    /// synchronous verification never panics.
    pub fn block_on<F, T>(fut: F) -> Result<T, AppPolicyError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let run = move || -> Result<T, AppPolicyError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| AppPolicyError::Evaluation(format!("symcc runtime init: {e}")))?;
            Ok(rt.block_on(fut))
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::spawn(run).join().map_err(|_| {
                AppPolicyError::Evaluation("symcc worker thread panicked".to_owned())
            })?
        } else {
            run()
        }
    }

    /// Verify monotonic refinement (`child => parent`) across all well-typed
    /// `DaemonApp::Action::"Invoke"` requests using `cedar-policy-symcc`.
    ///
    /// Strictly validates both policy sets and compiles [`SymEnv`] and [`CompiledPolicySet`]s
    /// before checking for `cvc5`. Returns `Ok(RefinementVerdict::SolverUnavailable)` cleanly
    /// if `cvc5` is not installed on `$CVC5` or `PATH`.
    pub fn verify_monotonic_refinement(
        parent: &AppCedarEngine,
        child: &AppCedarEngine,
    ) -> Result<RefinementVerdict, AppPolicyError> {
        let (schema, _warnings) = Schema::from_cedarschema_str(EMBEDDED_APP_SCHEMA)
            .map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;

        let validator = Validator::new(schema.clone());
        for (role, pset) in [("parent", parent.policies()), ("child", child.policies())] {
            let validation = validator.validate(pset, ValidationMode::Strict);
            if !validation.validation_passed() {
                let errs = validation
                    .validation_errors()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(AppPolicyError::ValidationFailed(format!("{role}: {errs}")));
            }
        }

        let _sym_env = app_request_env()?;
        let req_env = invoke_request_env()?;
        let compiled_schema =
            CompiledSchema::new(&schema).map_err(|e| AppPolicyError::SchemaParse(e.to_string()))?;
        let c_child = CompiledPolicySet::compile(child.policies(), &req_env, &compiled_schema)
            .map_err(|e| AppPolicyError::Evaluation(format!("compile child policy set: {e}")))?;
        let c_parent = CompiledPolicySet::compile(parent.policies(), &req_env, &compiled_schema)
            .map_err(|e| AppPolicyError::Evaluation(format!("compile parent policy set: {e}")))?;

        if !cvc5_available() {
            return Ok(RefinementVerdict::SolverUnavailable);
        }

        let implies = block_on(async move {
            let solver = LocalSolver::cvc5()
                .map_err(|e| AppPolicyError::Evaluation(format!("spawn cvc5 solver: {e}")))?;
            let mut compiler = CedarSymCompiler::new(solver)
                .map_err(|e| AppPolicyError::Evaluation(format!("init CedarSymCompiler: {e}")))?;
            compiler
                .check_implies_opt(&c_child, &c_parent)
                .await
                .map_err(|e| AppPolicyError::Evaluation(format!("symcc check_implies_opt: {e}")))
        })??;

        if implies {
            Ok(RefinementVerdict::MonotonicNarrowing)
        } else {
            Ok(RefinementVerdict::WideningDetected)
        }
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

    #[test]
    fn conservative_default_lattice_and_legacy_deserialization() {
        let ctx = AppPolicyContext::default();
        assert!(!ctx.read_only_hint);
        assert!(ctx.destructive_hint);
        assert!(!ctx.idempotent_hint);
        assert!(ctx.open_world_hint);
        assert!(ctx.server_id.is_empty());
        assert!(ctx.interface_cid.is_empty());
        assert_eq!(ctx.session_call_count, 0);
        assert_eq!(ctx.session_spend_cents, 0);
        assert!(!ctx.session_tainted);
        assert!(ctx.arg_paths.is_empty());
        assert!(ctx.arg_hosts.is_empty());
        assert!(ctx.arg_keys.is_empty());
        assert!(ctx.arg_values.is_empty());
        assert_eq!(ctx.arg_min_int, 0);
        assert_eq!(ctx.arg_max_int, 0);
        assert_eq!(ctx.besov_peak_q16, 0);
        assert_eq!(ctx.cascade_chirality_q16, 0);

        // Verify backward-compatible deserialization of a legacy 8-field payload
        // preserves Invariant I2 Total Conservatism defaults for omitted hints.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct LegacyAppPolicyContext {
            tool_name: String,
            amount_cents: i64,
            hour_utc: i64,
            transport_medium: String,
            oracle_feed_id: String,
            oracle_verified: bool,
            oracle_signer_count: i64,
            oracle_value_i64: i64,
        }

        let legacy = LegacyAppPolicyContext {
            tool_name: "fs.read".to_owned(),
            amount_cents: 0,
            hour_utc: 10,
            transport_medium: "lan".to_owned(),
            oracle_feed_id: String::new(),
            oracle_verified: false,
            oracle_signer_count: 0,
            oracle_value_i64: 0,
        };
        let encoded = sim_core::to_dag_cbor(&legacy).expect("encode legacy context");
        let decoded: AppPolicyContext =
            sim_core::from_dag_cbor(&encoded).expect("decode legacy into extended context");
        assert_eq!(decoded.tool_name, "fs.read");
        assert!(!decoded.read_only_hint);
        assert!(decoded.destructive_hint);
        assert!(!decoded.idempotent_hint);
        assert!(decoded.open_world_hint);
        assert!(!decoded.session_tainted);
        assert!(decoded.arg_paths.is_empty());
        assert_eq!(decoded.besov_peak_q16, 0);
        assert_eq!(decoded.cascade_chirality_q16, 0);
    }

    #[test]
    fn check_schema_valid_accepts_extended_rules_and_rejects_errors() {
        let valid_policy = r#"
@id("permit-pinned-readonly")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "mcp-docs" &&
  context.interfaceCid == "b3:0123456789abcdef" &&
  context.readOnlyHint &&
  !context.destructiveHint &&
  context.idempotentHint &&
  !context.openWorldHint &&
  !context.sessionTainted &&
  context.sessionCallCount < 100 &&
  context.sessionSpendCents <= 5000 &&
  context.argPaths.contains("/workspace/docs") &&
  !context.argHosts.contains("external.invalid") &&
  context.argKeys.contains("path") &&
  context.argValues.contains("mode=readonly") &&
  context.argMinInt >= 0 &&
  context.argMaxInt <= 4096
};
"#;
        AppCedarEngine::check_schema_valid(valid_policy).expect("valid extended schema policy");

        let syntax_err = AppCedarEngine::check_schema_valid("permit ( broken")
            .expect_err("syntax error must fail");
        assert!(matches!(syntax_err, AppPolicyError::PolicyParse(_)));

        let type_err = AppCedarEngine::check_schema_valid(
            r#"
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argPaths == "not-a-set"
};
"#,
        )
        .expect_err("type mismatch must fail strict validation");
        assert!(matches!(type_err, AppPolicyError::ValidationFailed(_)));
    }

    #[test]
    fn server_id_and_interface_cid_pinning_enforces_commitment() {
        let policy = r#"
@id("permit-pinned-interface")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "fs-local" &&
  context.interfaceCid == "blake3:aa11bb22cc33dd44"
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid pinning policy");

        let pinned = AppPolicyContext {
            tool_name: "fs.read".to_owned(),
            server_id: "fs-local".to_owned(),
            interface_cid: "blake3:aa11bb22cc33dd44".to_owned(),
            ..AppPolicyContext::default()
        };
        let ok = engine
            .evaluate(11, Tier::Medium, &pinned)
            .expect("eval pinned");
        assert!(ok.permit);
        assert_eq!(
            ok.fired_policies,
            vec!["permit-pinned-interface".to_owned()]
        );
        assert!(ok.diagnostics.is_empty());

        let drifted_cid = AppPolicyContext {
            interface_cid: "blake3:ff99ee88dd77cc66".to_owned(),
            ..pinned.clone()
        };
        assert!(
            !engine
                .evaluate(11, Tier::Medium, &drifted_cid)
                .expect("eval drifted cid")
                .permit
        );

        let wrong_server = AppPolicyContext {
            server_id: "fs-unpinned".to_owned(),
            ..pinned
        };
        assert!(
            !engine
                .evaluate(11, Tier::Medium, &wrong_server)
                .expect("eval wrong server")
                .permit
        );
    }

    #[test]
    fn structural_arg_projections_match_sets_and_int_bounds() {
        let policy = r#"
@id("permit-workspace-query")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argPaths.contains("/workspace/data.json") &&
  context.argHosts.contains("api.internal.example") &&
  context.argKeys.contains("filter.mode") &&
  context.argValues.contains("filter.mode=strict") &&
  context.argMinInt >= 1 &&
  context.argMaxInt <= 100
};

@id("forbid-restricted-path-or-host")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argPaths.contains("/etc/shadow") ||
  context.argHosts.contains("untrusted.example")
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid structural policy");

        let allowed = AppPolicyContext {
            tool_name: "query.run".to_owned(),
            // Deliberately include unsorted duplicates to verify deterministic BTreeSet projection.
            arg_paths: vec![
                "/workspace/data.json".to_owned(),
                "/workspace/data.json".to_owned(),
                "/workspace/index.json".to_owned(),
            ],
            arg_hosts: vec![
                "api.internal.example".to_owned(),
                "api.internal.example".to_owned(),
            ],
            arg_keys: vec!["filter.mode".to_owned(), "limit".to_owned()],
            arg_values: vec!["filter.mode=strict".to_owned(), "limit=50".to_owned()],
            arg_min_int: 1,
            arg_max_int: 50,
            ..AppPolicyContext::default()
        };
        let dec = engine
            .evaluate(19, Tier::Medium, &allowed)
            .expect("eval allowed structural");
        assert!(dec.permit);
        assert_eq!(
            dec.fired_policies,
            vec!["permit-workspace-query".to_owned()]
        );
        assert!(dec.diagnostics.is_empty());

        let forbidden_path = AppPolicyContext {
            arg_paths: vec!["/workspace/data.json".to_owned(), "/etc/shadow".to_owned()],
            ..allowed.clone()
        };
        let deny_path = engine
            .evaluate(19, Tier::Medium, &forbidden_path)
            .expect("eval forbidden path");
        assert!(!deny_path.permit);
        assert_eq!(
            deny_path.fired_policies,
            vec!["forbid-restricted-path-or-host".to_owned()]
        );

        let forbidden_host = AppPolicyContext {
            arg_hosts: vec![
                "api.internal.example".to_owned(),
                "untrusted.example".to_owned(),
            ],
            ..allowed.clone()
        };
        assert!(
            !engine
                .evaluate(19, Tier::Medium, &forbidden_host)
                .expect("eval forbidden host")
                .permit
        );

        let out_of_range = AppPolicyContext {
            arg_max_int: 101,
            ..allowed
        };
        assert!(
            !engine
                .evaluate(19, Tier::Medium, &out_of_range)
                .expect("eval out of range int")
                .permit
        );
    }

    #[test]
    fn session_taint_confinement_forbids_open_world_calls() {
        let policy = r#"
@id("permit-registered-tools")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "suite-a"
};

@id("forbid-tainted-open-world-confinement")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.sessionTainted && context.openWorldHint
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid confinement policy");

        // Untainted open-world invocation is permitted.
        let untainted = AppPolicyContext {
            tool_name: "http.fetch".to_owned(),
            server_id: "suite-a".to_owned(),
            session_tainted: false,
            open_world_hint: true,
            ..AppPolicyContext::default()
        };
        assert!(
            engine
                .evaluate(5, Tier::Medium, &untainted)
                .expect("eval untainted")
                .permit
        );

        // Tainted closed-world invocation is permitted.
        let tainted_closed = AppPolicyContext {
            tool_name: "local.summarize".to_owned(),
            server_id: "suite-a".to_owned(),
            session_tainted: true,
            read_only_hint: true,
            destructive_hint: false,
            open_world_hint: false,
            ..AppPolicyContext::default()
        };
        assert!(
            engine
                .evaluate(5, Tier::Medium, &tainted_closed)
                .expect("eval tainted closed-world")
                .permit
        );

        // Tainted invocation with default (omitted) hints is denied because
        // Invariant I2 conservative default sets `open_world_hint = true`.
        let tainted_default_hints = AppPolicyContext {
            tool_name: "unannotated.tool".to_owned(),
            server_id: "suite-a".to_owned(),
            session_tainted: true,
            ..AppPolicyContext::default()
        };
        let deny = engine
            .evaluate(5, Tier::Medium, &tainted_default_hints)
            .expect("eval tainted default hints");
        assert!(!deny.permit);
        assert_eq!(
            deny.fired_policies,
            vec!["forbid-tainted-open-world-confinement".to_owned()]
        );
    }

    #[test]
    fn session_budget_caps_enforce_call_count_and_spend_limits() {
        let policy = r#"
@id("permit-metered-tool")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "billing-mcp"
};

@id("forbid-session-budget-exceeded")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.sessionCallCount >= 20 || context.sessionSpendCents > 10000
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid budget policy");

        let within_budget = AppPolicyContext {
            tool_name: "invoice.issue".to_owned(),
            server_id: "billing-mcp".to_owned(),
            session_call_count: 19,
            session_spend_cents: 10_000,
            ..AppPolicyContext::default()
        };
        assert!(
            engine
                .evaluate(31, Tier::High, &within_budget)
                .expect("eval within budget")
                .permit
        );

        let over_calls = AppPolicyContext {
            session_call_count: 20,
            ..within_budget.clone()
        };
        let deny_calls = engine
            .evaluate(31, Tier::High, &over_calls)
            .expect("eval over calls");
        assert!(!deny_calls.permit);
        assert_eq!(
            deny_calls.fired_policies,
            vec!["forbid-session-budget-exceeded".to_owned()]
        );

        let over_spend = AppPolicyContext {
            session_spend_cents: 10_001,
            ..within_budget
        };
        let deny_spend = engine
            .evaluate(31, Tier::High, &over_spend)
            .expect("eval over spend");
        assert!(!deny_spend.permit);
        assert_eq!(
            deny_spend.fired_policies,
            vec!["forbid-session-budget-exceeded".to_owned()]
        );
    }

    #[cfg(feature = "symcc")]
    #[test]
    fn symcc_app_request_env_compiles_embedded_schema() {
        let sym_env = symcc_refinement::app_request_env()
            .expect("EMBEDDED_APP_SCHEMA must compile into SymEnv cleanly");
        // Verify symbolic environment compiled without requiring external cvc5 binary.
        let _ = format!("{sym_env:?}");
    }

    #[cfg(feature = "symcc")]
    #[test]
    fn symcc_verify_monotonic_refinement_narrowing_and_widening() {
        let parent_src = r#"
@id("parent-readonly-bounded")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.readOnlyHint &&
  !context.destructiveHint &&
  context.sessionSpendCents <= 10000
};
"#;
        let narrow_child_src = r#"
@id("child-strict-subset")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.readOnlyHint &&
  !context.destructiveHint &&
  !context.openWorldHint &&
  !context.sessionTainted &&
  context.sessionSpendCents <= 5000
};
"#;
        let wide_child_src = r#"
@id("child-widened-spend")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.readOnlyHint &&
  !context.destructiveHint &&
  context.sessionSpendCents <= 25000
};
"#;

        let parent = AppCedarEngine::from_cedar_str(parent_src).expect("parent engine");
        let narrow_child =
            AppCedarEngine::from_cedar_str(narrow_child_src).expect("narrow child engine");
        let wide_child = AppCedarEngine::from_cedar_str(wide_child_src).expect("wide child engine");

        let narrow_verdict = symcc_refinement::verify_monotonic_refinement(&parent, &narrow_child)
            .expect("verify narrow child");
        let wide_verdict = symcc_refinement::verify_monotonic_refinement(&parent, &wide_child)
            .expect("verify wide child");

        if symcc_refinement::cvc5_available() {
            assert_eq!(
                narrow_verdict,
                symcc_refinement::RefinementVerdict::MonotonicNarrowing
            );
            assert_eq!(
                wide_verdict,
                symcc_refinement::RefinementVerdict::WideningDetected
            );
        } else {
            assert_eq!(
                narrow_verdict,
                symcc_refinement::RefinementVerdict::SolverUnavailable
            );
            assert_eq!(
                wide_verdict,
                symcc_refinement::RefinementVerdict::SolverUnavailable
            );
        }
    }

    #[test]
    fn besov_peak_and_cascade_chirality_collar_enforces_banach_bounds() {
        let policy = r#"
@id("permit-coherent-dyadic-window")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "lob.order" &&
  context.besovPeakQ16 <= 262144
};

@id("forbid-besov-surge-or-heterochiral-churn")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.besovPeakQ16 > 262144 ||
  (context.besovPeakQ16 > 65536 && context.cascadeChiralityQ16 < -16384)
};
"#;
        let engine = AppCedarEngine::from_cedar_str(policy).expect("valid besov collar policy");

        let calm = AppPolicyContext {
            tool_name: "lob.order".to_owned(),
            besov_peak_q16: 131_072,
            cascade_chirality_q16: 32_768,
            ..AppPolicyContext::default()
        };
        let ok = engine.evaluate(77, Tier::High, &calm).expect("eval calm");
        assert!(ok.permit);
        assert_eq!(
            ok.fired_policies,
            vec!["permit-coherent-dyadic-window".to_owned()]
        );
        assert!(ok.diagnostics.is_empty());

        let surge = AppPolicyContext {
            besov_peak_q16: 524_288,
            ..calm.clone()
        };
        let deny_surge = engine.evaluate(77, Tier::High, &surge).expect("eval surge");
        assert!(!deny_surge.permit);
        assert_eq!(
            deny_surge.fired_policies,
            vec!["forbid-besov-surge-or-heterochiral-churn".to_owned()]
        );

        let churn = AppPolicyContext {
            besov_peak_q16: 131_072,
            cascade_chirality_q16: -32_768,
            ..calm
        };
        let deny_churn = engine.evaluate(77, Tier::High, &churn).expect("eval churn");
        assert!(!deny_churn.permit);
        assert_eq!(
            deny_churn.fired_policies,
            vec!["forbid-besov-surge-or-heterochiral-churn".to_owned()]
        );
    }

    #[cfg(feature = "symcc")]
    #[test]
    fn symcc_besov_collar_refinement() {
        let parent_src = r#"
@id("parent-besov-cap")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.besovPeakQ16 <= 524288
};
"#;
        let child_tight_src = r#"
@id("child-tight-besov-cap")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.besovPeakQ16 <= 262144 &&
  context.cascadeChiralityQ16 >= 0
};
"#;
        let parent = AppCedarEngine::from_cedar_str(parent_src).expect("parent");
        let child = AppCedarEngine::from_cedar_str(child_tight_src).expect("child");
        let verdict = symcc_refinement::verify_monotonic_refinement(&parent, &child)
            .expect("verify besov narrowing");
        if symcc_refinement::cvc5_available() {
            assert_eq!(
                verdict,
                symcc_refinement::RefinementVerdict::MonotonicNarrowing
            );
        } else {
            assert_eq!(
                verdict,
                symcc_refinement::RefinementVerdict::SolverUnavailable
            );
        }
    }
}
