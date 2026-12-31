//! `mesh-guard` — Dual-Era MCP JSON-RPC 2.0 Reference Monitor Sidecar (`I1–I7`) and
//! A2A v1.0 Agent Tool Guardrail Proxy.
//!
//! Provides two composition layers over `sim-core`, `mesh-iroh`, `AppCedarEngine`, and
//! `mesh-oracle`:
//! 1. **Drop-in Reference Monitor Proxy ([`monitor::ReferenceMonitorProxy`]):** Mediates
//!    stateful (`2024-11-05` / `2025-11-25` stdio) and stateless (`2026-07-28` Streamable
//!    HTTP) MCP servers across seven invariants:
//!    - **I1** canonical DAG-CBOR/BLAKE3 tool descriptor pinning ([`descriptor_pin`]).
//!    - **I2** conservative-top effect annotations & bounded Draft-07/`2020-12` schema
//!      validation ([`descriptor_pin`], [`schema_guard`]).
//!    - **I3** lossless structural argument projection into `AppCedarEngine` ([`schema_guard`]).
//!    - **I4** affine [`ExecutionLease`] budgets, checked cumulative spend, bounded FIFO
//!      nonce replay protection, and monotonic `Public <= Sensitive` taint egress confinement
//!      ([`lease_ledger`]).
//!    - **I5** live `RatchetStrict` revocation preemption via [`mesh_iroh::DaemonNode`].
//!    - **I6** crash-safe BLAKE3-chained `DMR1` causal receipt journal ([`lease_ledger`]).
//!    - **I7** optional behavioral continuity (`CyclicThrashDetector`), pure-integer
//!      3-point discrete Morse spend-impulse deferral (`IntegerMorseSpendGate`), and
//!      multi-scale `DyadicBanachGuard` ([`continuity_guard`], wired in
//!      [`lease_ledger::SessionLeaseLedger::reserve`]).
//! 2. **Direct Guardrail & A2A Proxy ([`LocalToolGuardrail`], [`A2aGuardProxy`], [`McpGuardServer`]):**
//!    Enforces `sim_core::ParamSchema`, minimum [`Tier`] & `scope_sub` attenuation, optional
//!    K-of-N [`mesh_oracle::OracleQuorumReport`] verification, `DaemonNode::evaluate_local_bundle`,
//!    deterministic BLAKE3 `receipt_cid` generation, and strictly gated local tool execution.

#![forbid(unsafe_code)]

pub mod a2a_proxy;
pub mod continuity_guard;
pub mod descriptor_pin;
pub mod http_transport;
pub mod lease_ledger;
pub mod mcp;
pub mod monitor;
pub mod schema_guard;
pub mod upstream_stdio;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use mesh_iroh::wire::{InvokeMeta, PolicyReceiptFrame};
use mesh_iroh::{AppPolicyContext, AppPolicyError, DaemonNode, NodeError, SessionBinding};
use mesh_oracle::{OracleError, OracleQuorumPolicy, OracleQuorumReport};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sim_core::{
    A2aError, CapabilityBundle, Cid, DecisionKind, DenyReason, ParamSchema, ScopeEntry, Tier,
    WireError, blake3_cid, scope_sub, to_dag_cbor,
};
use thiserror::Error;
use tracing::debug;

pub use a2a_proxy::{A2aGuardProxy, A2aProxyOutcome};
pub use continuity_guard::{
    CONTINUITY_RING_CAPACITY, ContinuityVerdict, CyclicThrashDetector, DEFAULT_DYADIC_BESOV_CAP,
    DEFAULT_DYADIC_NU_BASE_Q12, DEFAULT_DYADIC_REVISIT_IMPULSE_Q16,
    DEFAULT_DYADIC_SPEND_BANACH_CAP, DEFAULT_DYADIC_SPEND_SCALE_SHIFT,
    DEFAULT_DYADIC_THRASH_ENSTROPHY_COLLAR, DEFAULT_DYADIC_WINDING_P, DEFAULT_DYADIC_WINDING_Q,
    DEFAULT_MORSE_CHI2_INTEGER_RATIO, DEFAULT_MORSE_EWMA_SHIFT, DEFAULT_MORSE_MIN_BASELINE_DELTA,
    DOMAIN_CONTINUITY_DEFAULT_ARGS, DOMAIN_CONTINUITY_TOOL_ID, DYADIC_FP_RING_CAPACITY,
    DyadicBanachConfig, DyadicBanachGuard, DyadicBanachVerdict, IntegerMorseSpendGate,
    InvocationFingerprint, MAX_THRASH_PERIOD_K, MorseSpendGateConfig, MorseSpendStatus,
    MorseSpendVerdict, discrete_morse_product_i128, fingerprint_tag_u64, is_strict_morse_extremum,
    tool_name_cid,
};
pub use descriptor_pin::{
    AnnotationOverrides, DOMAIN_MCP_TOOL_DESCRIPTOR, DescriptorRegistry, EffectiveAnnotations,
    LOCKFILE_SCHEMA_VERSION, MAX_SERVER_ID_LEN, MAX_TOOL_NAME_LEN, MULTI_SERVER_SEPARATOR,
    McpLockfile, PinnedToolEntry, ReconcileReport, RegisteredTool, ToolAnnotations, ToolDescriptor,
    ToolNamingMode, ToolPinState, canonicalize_json_value, validate_icon_uri, validate_server_id,
    validate_tool_name,
};
pub use http_transport::{
    DEFAULT_HTTP_ENDPOINT_PATH, DEFAULT_HTTP_TIMEOUT_MS, DEFAULT_MAX_HTTP_BODY_BYTES,
    DEFAULT_MAX_HTTP_HEADER_BYTES, DEFAULT_MAX_HTTP_RESPONSE_BYTES, HeaderEquivalenceError,
    HttpJsonRpcHandler, HttpSecurityConfig, HttpServerConfig, HttpSessionStore, HttpUpstreamConfig,
    JSONRPC_ERR_HEADER_MISMATCH, JSONRPC_ERR_MISSING_CAPABILITY,
    JSONRPC_ERR_UNSUPPORTED_PROTOCOL_VERSION, MAX_HTTP_HEADERS, UpstreamHttpClient,
    bind_mcp_http_listener, decode_chunked_body, decode_mcp_header_value, encode_mcp_header_value,
    encode_mirrored_headers, handle_http_connection, parse_sse_jsonrpc_events, serve_mcp_http,
    serve_mcp_http_once, validate_http_header_equivalence,
};
pub use lease_ledger::{
    CausalReceiptJournal, CausalReceiptRecord, CommittedReceipt, DEFAULT_MAX_OPEN_WORLD_CALLS,
    DEFAULT_MAX_TOTAL_CALLS, DEFAULT_MAX_TRACKED_NONCES, DOMAIN_GUARD_CAUSAL_CHAIN,
    DOMAIN_GUARD_LEASE_STATE, DOMAIN_GUARD_PAYLOAD_DIGEST, ExecutionLease,
    JournalVerificationReport, LeaseDenialReason, LeaseRequest, LeaseSnapshot,
    MAX_CANONICAL_JSON_DEPTH, MAX_RECEIPT_FRAME_BYTES, PendingReceipt, PersistedLeaseState,
    RECEIPT_JOURNAL_MAGIC, ReceiptOutcomeKind, SensitivityLabel, SessionBudgetPolicy,
    SessionLeaseLedger, canonical_json_cid,
};
pub use mcp::{
    AuthContextProvider, MAX_MCP_LINE_BYTES, MCP_PROTOCOL_VERSION, MCP_SERVER_NAME,
    MCP_SERVER_VERSION, McpGuardServer, McpInvokeMeta, McpMeshAuth, ResolvedAuthContext,
    StaticAuthContextProvider, param_schema_to_json_schema, serve_mcp_tcp, serve_mcp_tcp_once,
};
pub use mesh_iroh::chiral_dyadic::{ChiralDyadicCell64, HelicalPhaseT2};
pub use monitor::{
    BoxFuture, DEFAULT_DISCOVERY_TTL_MS, DOMAIN_MONITOR_LEASE_NONCE, EnforcementMode, ProtocolEra,
    ReferenceMonitorConfig, ReferenceMonitorProxy, UpstreamBackend,
};
pub use schema_guard::{
    ProjectedArgs, SchemaGuardError, SchemaLimits, canonicalize_path, project_arguments_for_policy,
    try_project_arguments_for_policy, validate_json_against_schema,
    validate_json_schema_definition,
};
pub use upstream_stdio::{
    BASELINE_SAFE_ENV_KEYS, DEFAULT_STDIO_MAX_LINE_BYTES, DEFAULT_STDIO_REQUEST_TIMEOUT_MS,
    DEFAULT_STDIO_SHUTDOWN_GRACE_MS, EnvPolicy, MAX_STDERR_CAPTURE_BYTES,
    MCP_META_CLIENT_CAPABILITIES, MCP_META_CLIENT_INFO, MCP_META_PROTOCOL_VERSION,
    ReverseCallPolicy, UpstreamStdioClient, UpstreamStdioConfig,
};

/// Domain separation prefix for deterministic BLAKE3 guardrail receipt CIDs.
pub const DOMAIN_GUARD_RECEIPT: &[u8] = b"daemon-mesh/v1/guard-receipt";

/// Errors surfaced by `mesh-guard` tool registration, authorization, MCP, or A2A proxying.
#[derive(Debug, Error)]
pub enum GuardError {
    #[error("A2A schema or frame validation error: {0}")]
    A2a(#[from] A2aError),
    #[error("oracle quorum verification failed: {0}")]
    Oracle(#[from] OracleError),
    #[error("daemon node error: {0}")]
    Node(#[from] NodeError),
    #[error("application policy error: {0}")]
    Policy(#[from] AppPolicyError),
    #[error("unknown guarded tool '{0}'")]
    UnknownTool(String),
    #[error("tool invocation denied ({reason:?}): {diagnostics:?}")]
    Denied {
        reason: Option<DenyReason>,
        diagnostics: Vec<String>,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("DAG-CBOR codec error: {0}")]
    Cbor(#[from] WireError),
    #[error("guardrail protocol error: {0}")]
    Protocol(String),
}

/// Declarative security policy and parameter specification for a single guarded tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardedToolSpec {
    pub name: String,
    pub description: String,
    pub required_tier: Tier,
    pub scope_action: u64,
    pub resource_mask: u64,
    pub param_schema: ParamSchema,
    pub requires_oracle_feed: Option<String>,
    pub oracle_policy: Option<OracleQuorumPolicy>,
    pub amount_param_key: Option<String>,
}

/// Synchronous local tool execution backend invoked strictly after authorization `Permit`.
pub trait ToolExecutor: Send + Sync + fmt::Debug {
    /// Execute `tool_name` with validated JSON `args` and return structured JSON output.
    fn execute(&self, tool_name: &str, args: &Value) -> Result<Value, String>;
}

/// Closure-backed [`ToolExecutor`] for lightweight inline handlers and tests.
pub struct ClosureToolExecutor<F> {
    handler: F,
}

impl<F> ClosureToolExecutor<F>
where
    F: Fn(&str, &Value) -> Result<Value, String> + Send + Sync,
{
    /// Wrap a closure `Fn(&str, &Value) -> Result<Value, String>` as a [`ToolExecutor`].
    #[must_use]
    pub const fn new(handler: F) -> Self {
        Self { handler }
    }
}

impl<F> fmt::Debug for ClosureToolExecutor<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClosureToolExecutor")
            .finish_non_exhaustive()
    }
}

impl<F> ToolExecutor for ClosureToolExecutor<F>
where
    F: Fn(&str, &Value) -> Result<Value, String> + Send + Sync,
{
    fn execute(&self, tool_name: &str, args: &Value) -> Result<Value, String> {
        (self.handler)(tool_name, args)
    }
}

type BoxedToolHandler = Box<dyn Fn(&Value) -> Result<Value, String> + Send + Sync>;

/// Deterministic `BTreeMap`-backed registry mapping tool names to boxed sync handlers.
#[derive(Default)]
pub struct StaticToolRegistry {
    handlers: BTreeMap<String, BoxedToolHandler>,
}

impl StaticToolRegistry {
    /// Construct an empty `StaticToolRegistry`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            handlers: BTreeMap::new(),
        }
    }

    /// Register a synchronous handler for `tool_name`.
    pub fn register<F>(&mut self, tool_name: impl Into<String>, handler: F) -> &mut Self
    where
        F: Fn(&Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        self.handlers.insert(tool_name.into(), Box::new(handler));
        self
    }

    /// Builder-style helper registering a handler and returning `self`.
    #[must_use]
    pub fn with_handler<F>(mut self, tool_name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        self.register(tool_name, handler);
        self
    }
}

impl fmt::Debug for StaticToolRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.handlers.keys().map(String::as_str).collect();
        f.debug_struct("StaticToolRegistry")
            .field("tools", &names)
            .finish()
    }
}

impl ToolExecutor for StaticToolRegistry {
    fn execute(&self, tool_name: &str, args: &Value) -> Result<Value, String> {
        let Some(handler) = self.handlers.get(tool_name) else {
            return Err(format!("no executor registered for tool '{tool_name}'"));
        };
        handler(args)
    }
}

/// Terminal authorization and execution outcome returned by [`LocalToolGuardrail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardrailOutcome {
    pub decision: DecisionKind,
    pub deny_reason: Option<DenyReason>,
    pub receipt_cid: Cid,
    pub fired_policies: Vec<String>,
    pub diagnostics: Vec<String>,
    pub tool_output: Option<Value>,
}

#[inline]
const fn tier_rank(tier: Tier) -> u8 {
    match tier {
        Tier::Low => 0,
        Tier::Medium => 1,
        Tier::High => 2,
    }
}

/// Local fail-closed tool authorization guardrail backed by a live `DaemonNode`.
#[derive(Debug, Clone)]
pub struct LocalToolGuardrail {
    tools: BTreeMap<String, GuardedToolSpec>,
    executor: Arc<dyn ToolExecutor>,
    transport_medium: String,
}

impl LocalToolGuardrail {
    /// Construct a new `LocalToolGuardrail` with default `"quic"` transport medium.
    #[must_use]
    pub fn new(executor: Arc<dyn ToolExecutor>) -> Self {
        Self {
            tools: BTreeMap::new(),
            executor,
            transport_medium: "quic".to_owned(),
        }
    }

    /// Override the `transport_medium` label projected into [`AppPolicyContext`].
    #[must_use]
    pub fn with_transport_medium(mut self, medium: impl Into<String>) -> Self {
        self.transport_medium = medium.into();
        self
    }

    /// Register a [`GuardedToolSpec`] by name.
    pub fn register_tool(&mut self, spec: GuardedToolSpec) -> &mut Self {
        self.tools.insert(spec.name.clone(), spec);
        self
    }

    /// Builder-style helper registering a [`GuardedToolSpec`] and returning `self`.
    #[must_use]
    pub fn with_tool(mut self, spec: GuardedToolSpec) -> Self {
        self.register_tool(spec);
        self
    }

    /// Return the deterministically ordered map of registered guarded tools.
    #[must_use]
    pub const fn tools(&self) -> &BTreeMap<String, GuardedToolSpec> {
        &self.tools
    }

    /// Look up a registered [`GuardedToolSpec`] by name.
    #[must_use]
    pub fn get_tool(&self, name: &str) -> Option<&GuardedToolSpec> {
        self.tools.get(name)
    }

    /// Return the configured transport medium label.
    #[must_use]
    pub fn transport_medium(&self) -> &str {
        &self.transport_medium
    }

    /// Authorize `tool_name` with `args` against `node`, optional `oracle_report`, and
    /// `AppCedarEngine`, executing the underlying tool strictly on `DecisionKind::Permit`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_execute(
        &self,
        node: &DaemonNode,
        binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        tool_name: &str,
        args: &Value,
        oracle_report: Option<&OracleQuorumReport>,
    ) -> Result<GuardrailOutcome, GuardError> {
        let (outcome, _receipt_frame) = self.authorize_and_execute_with_receipt(
            node,
            binding,
            meta,
            bundle,
            tool_name,
            args,
            oracle_report,
        )?;
        Ok(outcome)
    }

    /// Same as [`Self::authorize_and_execute`], also returning the raw [`PolicyReceiptFrame`]
    /// so callers (such as [`A2aGuardProxy`]) can embed the canonical `PolicyReceipt`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_execute_with_receipt(
        &self,
        node: &DaemonNode,
        binding: &SessionBinding,
        meta: &InvokeMeta,
        bundle: &CapabilityBundle,
        tool_name: &str,
        args: &Value,
        oracle_report: Option<&OracleQuorumReport>,
    ) -> Result<(GuardrailOutcome, PolicyReceiptFrame), GuardError> {
        // 1. Lookup tool spec & strictly validate arguments before touching any executor.
        let spec = self
            .tools
            .get(tool_name)
            .ok_or_else(|| GuardError::UnknownTool(tool_name.to_owned()))?;
        spec.param_schema.validate(args)?;

        // 2. Enforce minimum security tier and required capability scope attenuation.
        if tier_rank(meta.tier) < tier_rank(spec.required_tier) {
            return Err(GuardError::Denied {
                reason: Some(DenyReason::PolicyForbid),
                diagnostics: vec![format!(
                    "insufficient-tier: tool '{tool_name}' requires {:?}, got {:?}",
                    spec.required_tier, meta.tier
                )],
            });
        }
        let tool_scope = [ScopeEntry {
            action: spec.scope_action,
            resource_mask: spec.resource_mask,
        }];
        if let Some(ref req_scope) = meta.required_scope {
            if !scope_sub(&tool_scope, req_scope) {
                return Err(GuardError::Denied {
                    reason: Some(DenyReason::ScopeEscalation),
                    diagnostics: vec![format!(
                        "scope-escalation: meta.required_scope does not cover tool '{tool_name}'"
                    )],
                });
            }
        } else if let Some(leaf) = bundle.chain.last()
            && !scope_sub(&tool_scope, &leaf.body.scope)
        {
            return Err(GuardError::Denied {
                reason: Some(DenyReason::ScopeEscalation),
                diagnostics: vec![format!(
                    "scope-escalation: delegation leaf scope does not cover tool '{tool_name}'"
                )],
            });
        }

        // 3. Verify optional or required K-of-N OracleQuorumReport against trusted registry & state.
        let now = node.shared_context().clock.now_unix_secs();
        let (oracle_feed_id, oracle_verified, oracle_signer_count, oracle_value_i64) =
            if spec.requires_oracle_feed.is_some() || oracle_report.is_some() {
                let registry_snap = node
                    .shared_context()
                    .registry
                    .read()
                    .map_err(|_| GuardError::Protocol("registry lock poisoned".to_owned()))?
                    .clone();
                let state_snap = node.state_snapshot();
                let default_policy = OracleQuorumPolicy {
                    quorum_k: 1,
                    max_age_sec: 300,
                    max_dispersion: 0,
                };
                let policy = spec.oracle_policy.unwrap_or(default_policy);

                if let Some(expected_feed) = &spec.requires_oracle_feed {
                    let Some(report) = oracle_report else {
                        return Err(GuardError::Denied {
                            reason: Some(DenyReason::PolicyForbid),
                            diagnostics: vec![format!(
                                "missing-required-oracle-report: feed '{expected_feed}'"
                            )],
                        });
                    };
                    if report.feed_id != *expected_feed {
                        return Err(GuardError::Denied {
                            reason: Some(DenyReason::PolicyForbid),
                            diagnostics: vec![format!(
                                "oracle-feed-mismatch: got '{}', expected '{expected_feed}'",
                                report.feed_id
                            )],
                        });
                    }
                    report.verify(&registry_snap, &state_snap, now, &policy)?;
                    (
                        report.feed_id.clone(),
                        true,
                        i64::try_from(report.signer_dids.len()).unwrap_or(i64::MAX),
                        report.scaled_int_value().unwrap_or(0),
                    )
                } else if let Some(report) = oracle_report {
                    report.verify(&registry_snap, &state_snap, now, &policy)?;
                    (
                        report.feed_id.clone(),
                        true,
                        i64::try_from(report.signer_dids.len()).unwrap_or(i64::MAX),
                        report.scaled_int_value().unwrap_or(0),
                    )
                } else {
                    (String::new(), false, 0, 0)
                }
            } else {
                (String::new(), false, 0, 0)
            };

        // 4. Project application attributes and lossless structural arguments into `AppPolicyContext`
        //    (failing closed if any Invariant I3 projection bound or path encoding check fails).
        let projected = try_project_arguments_for_policy(
            args,
            spec.amount_param_key.as_deref(),
            SchemaLimits::default(),
        )?;
        let hour_utc = ((now % 86_400) / 3_600) as i64;
        let mut app_ctx = AppPolicyContext {
            tool_name: tool_name.to_owned(),
            hour_utc,
            transport_medium: self.transport_medium.clone(),
            oracle_feed_id,
            oracle_verified,
            oracle_signer_count,
            oracle_value_i64,
            ..AppPolicyContext::default()
        };
        projected.apply_to_context(&mut app_ctx);

        // 5. Evaluate capability bundle + AppCedar policy via `DaemonNode::evaluate_local_bundle`.
        let (receipt_frame, channel_binding_mismatch, _permitted_epoch) =
            node.evaluate_local_bundle(binding, meta, bundle, Some(&app_ctx));
        debug!(
            tool = tool_name,
            decision = ?receipt_frame.decision,
            deny_reason = ?receipt_frame.deny_reason,
            channel_binding_mismatch,
            "mesh-guard evaluated tool request"
        );

        // 6. Compute deterministic BLAKE3 receipt CID over the DAG-CBOR encoded PolicyReceiptFrame.
        let receipt_cbor = to_dag_cbor(&receipt_frame)?;
        let receipt_cid = blake3_cid(DOMAIN_GUARD_RECEIPT, &receipt_cbor);

        // 7. Execute the local tool ONLY when `receipt_frame.decision == DecisionKind::Permit`.
        let tool_output = if receipt_frame.decision == DecisionKind::Permit {
            let output = self
                .executor
                .execute(tool_name, args)
                .map_err(|err| GuardError::Protocol(format!("tool execution failed: {err}")))?;
            Some(output)
        } else {
            None
        };

        let outcome = GuardrailOutcome {
            decision: receipt_frame.decision,
            deny_reason: receipt_frame.deny_reason,
            receipt_cid,
            fired_policies: receipt_frame.cedar_receipt.fired_policies.clone(),
            diagnostics: receipt_frame.cedar_receipt.diagnostics.clone(),
            tool_output,
        };
        Ok((outcome, receipt_frame))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mesh_iroh::enrollment::{DeviceRole, RootTrustManifest, VerifiedTrustManifest};
    use mesh_iroh::transport::TransportMode;
    use mesh_iroh::wire::InvokeMeta;
    use mesh_iroh::witness::VirtualClock;
    use mesh_iroh::{
        AppCedarEngine, AuthPolicyMode, DaemonNode, DaemonNodeConfig, GossipKeyMode,
        PqEnforcementPolicy, SessionBinding,
    };
    use mesh_oracle::{
        ObservationValue, OracleObservationBody, OracleQuorumPolicy, OracleQuorumReport,
        SignedOracleObservation, aggregate_quorum_report,
    };
    use serde_json::json;
    use sim_core::{
        CapabilityBundle, Cid, DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS,
        DOMAIN_EPOCH, DaemonKeypair, DecisionKind, DelegationBody, DenyReason, Did, EpochHeader,
        Hash, NodeState, NumericBound, ParamSchema, ScopeEntry, Sig, SignedDelegation, Tier,
        blake3_cid, compute_successor_commitment, epoch_payload_hash,
    };

    use super::*;

    pub const ROOT_DID: Did = 1;
    pub const PRESENTER_DID: Did = 2;
    pub const GUARD_DID: Did = 3;
    pub const ORACLE_1_DID: Did = 101;
    pub const ORACLE_2_DID: Did = 102;
    pub const ORACLE_3_DID: Did = 103;
    /// 2026-01-01T14:00:00Z (`hourUtc = 14`).
    pub const NOW_TS: u64 = 1_767_276_000;

    pub fn seed_for(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    pub struct GuardTestHarness {
        pub salt: u8,
        pub kp_root: DaemonKeypair,
        pub kp_presenter: DaemonKeypair,
        pub kp_guard: DaemonKeypair,
        pub kp_o1: DaemonKeypair,
        pub kp_o2: DaemonKeypair,
        pub kp_o3: DaemonKeypair,
        pub manifest: VerifiedTrustManifest,
        pub epoch_cid: Cid,
        pub base_state: NodeState,
    }

    impl GuardTestHarness {
        pub fn new(salt: u8) -> Self {
            let kp_root = DaemonKeypair::from_seed(ROOT_DID, seed_for(ROOT_DID, salt));
            let kp_presenter =
                DaemonKeypair::from_seed(PRESENTER_DID, seed_for(PRESENTER_DID, salt));
            let kp_guard = DaemonKeypair::from_seed(GUARD_DID, seed_for(GUARD_DID, salt));
            let kp_o1 = DaemonKeypair::from_seed(ORACLE_1_DID, seed_for(ORACLE_1_DID, salt));
            let kp_o2 = DaemonKeypair::from_seed(ORACLE_2_DID, seed_for(ORACLE_2_DID, salt));
            let kp_o3 = DaemonKeypair::from_seed(ORACLE_3_DID, seed_for(ORACLE_3_DID, salt));

            let kp_succ =
                DaemonKeypair::from_seed(ROOT_DID, seed_for(ROOT_DID, salt.wrapping_add(99)));
            let succ_comm = compute_successor_commitment(&kp_succ.public_key_bytes());
            let topic = b"did:daemon-mesh:guard-test:1";
            let gossip_key = RootTrustManifest::derive_mesh_gossip_key(ROOT_DID, topic, &[salt]);
            let mut raw = RootTrustManifest::new(&kp_root, topic.to_vec(), gossip_key, succ_comm);
            for (did, kp, role) in [
                (PRESENTER_DID, &kp_presenter, DeviceRole::Presenter),
                (GUARD_DID, &kp_guard, DeviceRole::Actuator),
                (ORACLE_1_DID, &kp_o1, DeviceRole::ProximityWitness),
                (ORACLE_2_DID, &kp_o2, DeviceRole::ProximityWitness),
                (ORACLE_3_DID, &kp_o3, DeviceRole::ProximityWitness),
            ] {
                raw.enroll(&kp_root, did, kp.public_key_bytes(), [role], NOW_TS - 500)
                    .expect("enroll device");
            }
            let manifest = raw.verify().expect("verify manifest");

            let epoch_cid = blake3_cid(DOMAIN_EPOCH, b"mesh-guard-genesis-epoch-v1");
            let mut genesis_epoch = EpochHeader {
                author: ROOT_DID,
                seq: 0,
                parents: vec![],
                witness_countersigs: vec![],
                timestamp: NOW_TS - 10,
                root_hash: Hash::from(epoch_cid),
                sig: Sig {
                    signer: ROOT_DID,
                    payload_hash: Hash::ZERO,
                    tag: 1,
                },
            };
            genesis_epoch.sig.payload_hash = epoch_payload_hash(&genesis_epoch);

            let base_state = NodeState {
                local_clock: NOW_TS,
                revoked_cids: vec![],
                revoked_dids: vec![],
                trusted_witnesses: vec![ORACLE_1_DID, ORACLE_2_DID, ORACLE_3_DID],
                trusted_authenticators: vec![],
                known_epochs: vec![genesis_epoch],
                equivocators: vec![],
                quorum_k: 2,
                max_chain_depth: 4,
                radius_cm: 300,
                max_witness_age_sec: 30,
                max_presence_age_sec: 30,
                active_root_epoch: manifest.root_epoch(),
                active_manifest_hash: Hash::from(manifest.manifest_cid()),
                active_successor_commitment: Hash::from(succ_comm),
                root_equivocated: false,
                recovery_pending: false,
                recovery_start_epoch: 0,
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                current_checkpoint_epoch: 100,
                last_veto_epoch: None,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
                known_root_manifests: vec![],
            };

            Self {
                salt,
                kp_root,
                kp_presenter,
                kp_guard,
                kp_o1,
                kp_o2,
                kp_o3,
                manifest,
                epoch_cid,
                base_state,
            }
        }

        pub async fn spawn_guard_node(&self, app_policy: Option<&str>) -> Arc<DaemonNode> {
            let mode = match app_policy {
                Some(src) => AuthPolicyMode::FastKernelWithAppCedar(Some(Arc::new(
                    AppCedarEngine::from_cedar_str(src).expect("valid app cedar"),
                ))),
                None => AuthPolicyMode::default(),
            };
            let cfg = DaemonNodeConfig {
                did: GUARD_DID,
                secret_seed: seed_for(GUARD_DID, self.salt),
                trust_manifest: self.manifest.clone(),
                initial_state: self.base_state.clone(),
                transport_mode: TransportMode::loopback(),
                transport_hook: None,
                clock: Arc::new(VirtualClock::new(NOW_TS)),
                gossip_bootstrap: vec![],
                policy_engine: None,
                ranging_sensor: None,
                max_bound_rtt_ns: None,
                session_binding_verifier: None,
                pq_policy: PqEnforcementPolicy::default(),
                crypto_provider: None,
                durable_dir: None,
                signer_backend: None,
                gossip_key_mode: GossipKeyMode::StaticCompat,
            };
            // Ensure secret_seed matches kp_guard enrolled in manifest:
            let _ = &self.kp_guard;
            Arc::new(
                DaemonNode::spawn_with_policy_mode(cfg, mode)
                    .await
                    .expect("spawn guard node"),
            )
        }

        pub fn presenter_binding(&self) -> SessionBinding {
            SessionBinding::Ed25519EndpointId(self.kp_presenter.public_key_bytes())
        }

        pub fn signed_bundle(&self, action: u64, resource_mask: u64) -> CapabilityBundle {
            let del = SignedDelegation::sign(
                &self.kp_root,
                DelegationBody {
                    issuer: ROOT_DID,
                    audience: PRESENTER_DID,
                    scope: vec![ScopeEntry {
                        action,
                        resource_mask,
                    }],
                    not_before: NOW_TS - 3_600,
                    expiry: NOW_TS + 86_400,
                    parent_cid: None,
                },
            )
            .expect("sign delegation");
            CapabilityBundle {
                chain: vec![del],
                witnesses: vec![],
                history_merkle_root: Some(self.epoch_cid),
                presence: None,
            }
        }

        pub fn oracle_report_scaled(
            &self,
            feed_id: &str,
            round: u64,
            value: i64,
            policy: &OracleQuorumPolicy,
        ) -> OracleQuorumReport {
            let obs: Vec<SignedOracleObservation> = [
                (&self.kp_o1, ORACLE_1_DID),
                (&self.kp_o2, ORACLE_2_DID),
                (&self.kp_o3, ORACLE_3_DID),
            ]
            .into_iter()
            .map(|(kp, did)| {
                SignedOracleObservation::sign(
                    kp,
                    OracleObservationBody {
                        feed_id: feed_id.to_owned(),
                        round,
                        oracle_did: did,
                        observed_at: NOW_TS - 5,
                        value: ObservationValue::ScaledInt(value),
                    },
                )
                .expect("sign oracle obs")
            })
            .collect();
            let reg = self.manifest.build_key_registry();
            let outcome = aggregate_quorum_report(
                feed_id,
                round,
                &obs,
                &reg,
                &self.base_state,
                NOW_TS,
                policy,
            )
            .expect("aggregate quorum report");
            outcome.report.expect("quorum report present")
        }

        pub fn payment_tool_spec(
            requires_oracle_feed: Option<String>,
            oracle_policy: Option<OracleQuorumPolicy>,
        ) -> GuardedToolSpec {
            let mut numeric_bounds = BTreeMap::new();
            numeric_bounds.insert(
                "amountCents".to_owned(),
                NumericBound {
                    min: 1.0,
                    max: 1_000_000.0,
                },
            );
            GuardedToolSpec {
                name: "payments.transfer".to_owned(),
                description: "Transfer funds under capability + AppCedar spend cap".to_owned(),
                required_tier: Tier::Medium,
                scope_action: 7,
                resource_mask: 0x0F,
                param_schema: ParamSchema {
                    schema_id: "payments.transfer.v1".to_owned(),
                    required_keys: vec!["to".to_owned(), "amountCents".to_owned()],
                    numeric_bounds,
                    allow_additional_properties: false,
                },
                requires_oracle_feed,
                oracle_policy,
                amount_param_key: Some("amountCents".to_owned()),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_cedar_spend_cap_permits_within_limit_and_denies_over_limit() {
        let fx = GuardTestHarness::new(1);
        let policy = r#"
@id("permit-payments")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "payments.transfer"
};

@id("forbid-over-500-usd")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.amountCents > 50000
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let registry = StaticToolRegistry::new().with_handler("payments.transfer", move |args| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "status": "settled", "amountCents": args["amountCents"] }))
        });
        let guardrail = LocalToolGuardrail::new(Arc::new(registry))
            .with_tool(GuardTestHarness::payment_tool_spec(None, None));

        let bundle = fx.signed_bundle(7, 0xFF);
        let binding = fx.presenter_binding();

        // 1) Under cap ($250.00 = 25000 cents) -> Permit and executor runs once.
        let ok = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(1, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "did:peer:9", "amountCents": 25_000 }),
                None,
            )
            .expect("under-cap call succeeds");
        assert_eq!(ok.decision, DecisionKind::Permit);
        assert_eq!(ok.deny_reason, None);
        assert_eq!(ok.fired_policies, vec!["permit-payments".to_owned()]);
        assert_eq!(
            ok.tool_output,
            Some(json!({ "status": "settled", "amountCents": 25_000 }))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2) Over cap ($750.00 = 75000 cents) -> Deny(PolicyForbid) and executor MUST NOT run!
        let denied = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(2, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "did:peer:9", "amountCents": 75_000 }),
                None,
            )
            .expect("over-cap call returns Deny outcome");
        assert_eq!(denied.decision, DecisionKind::Deny);
        assert_eq!(denied.deny_reason, Some(DenyReason::PolicyForbid));
        assert_eq!(
            denied.fired_policies,
            vec!["forbid-over-500-usd".to_owned()]
        );
        assert!(denied.tool_output.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3) Out-of-bounds parameter rejected by ParamSchema before touching executor.
        let err = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(3, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "did:peer:9", "amountCents": 9_999_999 }),
                None,
            )
            .expect_err("out-of-bounds arg must fail closed");
        assert!(matches!(err, GuardError::A2a(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn required_oracle_quorum_report_gates_execution() {
        let fx = GuardTestHarness::new(1);
        let policy = r#"
@id("permit-oracle-gated")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.oracleVerified &&
  context.oracleFeedId == "btc-usd-spot" &&
  context.oracleSignerCount >= 2 &&
  context.oracleValue >= 90000
};
"#;
        let oracle_policy = OracleQuorumPolicy {
            quorum_k: 2,
            max_age_sec: 60,
            max_dispersion: 500,
        };
        let node = fx.spawn_guard_node(Some(policy)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let exec = ClosureToolExecutor::new(move |tool, args| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "tool": tool, "args": args }))
        });
        let guardrail =
            LocalToolGuardrail::new(Arc::new(exec)).with_tool(GuardTestHarness::payment_tool_spec(
                Some("btc-usd-spot".to_owned()),
                Some(oracle_policy),
            ));

        let bundle = fx.signed_bundle(7, 0xFF);
        let binding = fx.presenter_binding();
        let args = json!({ "to": "did:peer:9", "amountCents": 10_000 });

        // 1) Missing required oracle report fails closed.
        let missing_err = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(10, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &args,
                None,
            )
            .expect_err("missing oracle report must fail");
        assert!(matches!(missing_err, GuardError::Denied { .. }));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 2) Valid 3-of-3 oracle report permits execution.
        let valid_report = fx.oracle_report_scaled("btc-usd-spot", 1, 95_000, &oracle_policy);
        let permit = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(11, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &args,
                Some(&valid_report),
            )
            .expect("valid oracle report succeeds");
        assert_eq!(permit.decision, DecisionKind::Permit);
        assert!(permit.tool_output.is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3) Tampered oracle report signature fails verification before touching executor.
        let mut tampered_report = valid_report.clone();
        tampered_report.observations[0].signature[0] ^= 0xFF;
        let tampered_err = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(12, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &args,
                Some(&tampered_report),
            )
            .expect_err("tampered oracle report must fail");
        assert!(matches!(tampered_err, GuardError::Oracle(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4) Valid oracle report below Cedar threshold (80000 < 90000) -> Cedar Deny.
        let low_price_report = fx.oracle_report_scaled("btc-usd-spot", 2, 80_000, &oracle_policy);
        let low_dec = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(13, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &args,
                Some(&low_price_report),
            )
            .expect("valid oracle below cedar threshold returns Deny");
        assert_eq!(low_dec.decision, DecisionKind::Deny);
        assert_eq!(low_dec.deny_reason, Some(DenyReason::PolicyForbid));
        assert!(low_dec.tool_output.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn guardrail_projects_structural_args_and_conservative_defaults_into_app_cedar() {
        let fx = GuardTestHarness::new(0xA4);
        let policy = r#"
@id("permit-safe-payment-projection")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "payments.transfer" &&
  context.destructiveHint &&
  context.openWorldHint &&
  context.argKeys.contains("to") &&
  context.argValues.contains("to=did:peer:9") &&
  context.argMinInt >= 1 &&
  context.argMaxInt <= 50000
};

@id("forbid-disallowed-recipient")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argValues.contains("to=did:peer:blocked")
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let exec = ClosureToolExecutor::new(move |_tool, args| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true, "to": args["to"] }))
        });
        let guardrail = LocalToolGuardrail::new(Arc::new(exec))
            .with_tool(GuardTestHarness::payment_tool_spec(None, None));
        let bundle = fx.signed_bundle(7, 0xFF);
        let binding = fx.presenter_binding();

        let allowed = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(20, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "did:peer:9", "amountCents": 12_500 }),
                None,
            )
            .expect("projected allowed call");
        assert_eq!(allowed.decision, DecisionKind::Permit);
        assert_eq!(
            allowed.fired_policies,
            vec!["permit-safe-payment-projection".to_owned()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let blocked = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(21, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "did:peer:blocked", "amountCents": 12_500 }),
                None,
            )
            .expect("projected blocked call returns Deny");
        assert_eq!(blocked.decision, DecisionKind::Deny);
        assert_eq!(
            blocked.fired_policies,
            vec!["forbid-disallowed-recipient".to_owned()]
        );
        assert!(blocked.tool_output.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn guardrail_fails_closed_on_truncated_projection() {
        let fx = GuardTestHarness::new(0xA5);
        let policy = r#"
@id("permit-all-payments")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "payments.transfer"
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let exec = ClosureToolExecutor::new(move |_tool, _args| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true }))
        });
        let guardrail = LocalToolGuardrail::new(Arc::new(exec))
            .with_tool(GuardTestHarness::payment_tool_spec(None, None));
        let bundle = fx.signed_bundle(7, 0xFF);
        let binding = fx.presenter_binding();

        // String value exceeding `SchemaLimits::default().max_string_value_bytes` (256)
        // triggers fail-closed projection truncation BEFORE policy evaluation or tool execution.
        let oversized_to = "a".repeat(300);
        let err = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(30, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": oversized_to, "amountCents": 100 }),
                None,
            )
            .expect_err("truncated projection must fail closed");
        assert!(matches!(err, GuardError::Protocol(ref msg) if msg.contains("truncated")));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Percent-encoded NUL byte in file:// URI also fails closed without calling executor.
        let err_nul = guardrail
            .authorize_and_execute(
                &node,
                &binding,
                &InvokeMeta::new(31, 1, Tier::Medium),
                &bundle,
                "payments.transfer",
                &json!({ "to": "file:///etc/passwd%00.txt", "amountCents": 100 }),
                None,
            )
            .expect_err("NUL byte file:// URI must fail closed");
        assert!(matches!(err_nul, GuardError::Protocol(ref msg) if msg.contains("truncated")));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }
}

#[cfg(kani)]
mod kani_proofs;
