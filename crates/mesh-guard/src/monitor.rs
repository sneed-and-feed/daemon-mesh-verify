//! Reference Monitor Proxy Core composing Invariants I1–I7 (with optional I7 behavioral
//! continuity, Morse spend-impulse, and `DyadicBanachGuard` gates via [`SessionLeaseLedger`])
//! over `descriptor_pin`, `schema_guard`, `lease_ledger`, `continuity_guard`, `app_policy`,
//! and `DaemonNode`.
//!
//! Mediates dual-era MCP JSON-RPC 2.0 traffic:
//! - Legacy/stateful MCP (`2024-11-05` / `2025-11-25`) via `initialize` + `tools/list` + `tools/call`.
//! - Modern stateless MCP (`2026-07-28`) via `server/discover` + `tools/list` + `tools/call`
//!   with `resultType: "complete"` and `cacheScope: "private"` metadata.
//! - Supports both `1:1` single-server passthrough and `N`-server multiplexed aggregation
//!   (`<server_id>__<tool_name>`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use mesh_iroh::{AppPolicyContext, DaemonNode};
use mesh_oracle::OracleQuorumPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sim_core::{Cid, DecisionKind, DenyReason, blake3_cid, decode_hex_32};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tracing::debug;

use crate::GuardError;
use crate::descriptor_pin::{
    DescriptorRegistry, EffectiveAnnotations, McpLockfile, ReconcileReport, ToolDescriptor,
    ToolPinState, validate_server_id,
};
use crate::lease_ledger::{
    CausalReceiptJournal, CommittedReceipt, LeaseRequest, LeaseSnapshot, PendingReceipt,
    ReceiptOutcomeKind, SessionLeaseLedger, canonical_json_cid,
};
use crate::mcp::{
    AuthContextProvider, MAX_MCP_LINE_BYTES, MCP_SERVER_NAME, MCP_SERVER_VERSION, McpMeshAuth,
    ResolvedAuthContext,
};
use crate::schema_guard::{
    SchemaLimits, try_project_arguments_for_policy, validate_json_against_schema,
    validate_json_schema_definition,
};

/// Domain separation prefix for deterministic monitor-derived at-most-once lease nonces.
pub const DOMAIN_MONITOR_LEASE_NONCE: &[u8] = b"daemon-mesh/v1/monitor-lease-nonce";

/// Default `ttlMs` advertised in `2026-07-28` `server/discover` responses.
pub const DEFAULT_DISCOVERY_TTL_MS: u64 = 30_000;

/// Supported Model Context Protocol (MCP) protocol eras for dual-era mediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProtocolEra {
    /// Legacy stateful MCP (`2024-11-05`).
    Legacy2024_11_05,
    /// Stateful MCP (`2025-11-25`) using `initialize` and `Mcp-Session-Id`.
    Stateful2025_11_25,
    /// Modern stateless MCP (`2026-07-28`) using `server/discover` and mirrored HTTP headers.
    Stateless2026_07_28,
}

impl ProtocolEra {
    /// Canonical MCP `protocolVersion` string for this era.
    #[must_use]
    pub const fn as_version_str(&self) -> &'static str {
        match self {
            Self::Legacy2024_11_05 => "2024-11-05",
            Self::Stateful2025_11_25 => "2025-11-25",
            Self::Stateless2026_07_28 => "2026-07-28",
        }
    }

    /// Parse a canonical MCP `protocolVersion` string into a [`ProtocolEra`].
    #[must_use]
    pub fn from_version_str(version: &str) -> Option<Self> {
        match version.trim() {
            "2024-11-05" => Some(Self::Legacy2024_11_05),
            "2025-11-25" => Some(Self::Stateful2025_11_25),
            "2026-07-28" => Some(Self::Stateless2026_07_28),
            _ => None,
        }
    }

    /// Return `true` iff this era is the modern stateless `2026-07-28` specification.
    #[must_use]
    pub const fn is_stateless_2026(&self) -> bool {
        matches!(self, Self::Stateless2026_07_28)
    }
}

impl fmt::Display for ProtocolEra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_version_str())
    }
}

/// Reference monitor enforcement discipline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EnforcementMode {
    /// Fail-closed enforcement: denied, quarantined, invalid, or lease-rejected invocations
    /// are blocked without ever reaching an upstream MCP backend.
    #[default]
    Enforce,
    /// Shadow observation mode: records [`ReceiptOutcomeKind::AuditWouldDeny`] for policy,
    /// quarantine, or lease denials and proceeds to upstream execution while still writing
    /// complete causal receipts.
    Audit,
}

/// Heap-allocated `Send` future alias used by [`UpstreamBackend`] without external proc-macro crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-agnostic upstream MCP server backend (implemented by `UpstreamStdioClient`,
/// `UpstreamHttpClient`, and deterministic in-memory test backends).
pub trait UpstreamBackend: Send + Sync + fmt::Debug {
    /// Unique operator-assigned identifier for this upstream MCP server.
    fn server_id(&self) -> &str;

    /// Negotiated or configured MCP protocol era of this upstream server.
    fn protocol_era(&self) -> ProtocolEra;

    /// Retrieve the upstream server's current MCP `tools/list` descriptors.
    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<ToolDescriptor>, GuardError>>;

    /// Invoke `raw_tool_name` on the upstream server with validated JSON `arguments`
    /// and optional stripped `_meta`.
    fn call_tool(
        &self,
        raw_tool_name: String,
        arguments: Value,
        meta: Option<Value>,
    ) -> BoxFuture<'_, Result<Value, GuardError>>;

    /// Gracefully shut down the upstream connection or supervised child process.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), GuardError>>;
}

/// Declarative configuration for [`ReferenceMonitorProxy`].
#[derive(Debug, Clone)]
pub struct ReferenceMonitorConfig {
    /// Optional static descriptor lockfile pinning `(server_id, tool_name) -> interface_cid`.
    pub lockfile: Option<McpLockfile>,
    /// When `true`, any tool absent from `lockfile` is quarantined fail-closed.
    pub fail_closed_on_unpinned: bool,
    /// Reference monitor enforcement mode (`Enforce` default, or `Audit` shadow mode).
    pub enforcement_mode: EnforcementMode,
    /// Resource bounds for JSON Schema validation and structural argument projection.
    pub schema_limits: SchemaLimits,
    /// Transport medium label projected into `AppPolicyContext::transport_medium`.
    pub transport_medium: String,
    /// When `true`, an explicit Cedar `Permit` evaluated with `sessionTainted == true`
    /// authorizes declassification for the affine lease ledger's egress confinement gate.
    pub allow_policy_declassification: bool,
    /// Optional per-tool oracle quorum requirements: `tool_name -> (expected_feed_id, policy)`.
    pub oracle_policies: BTreeMap<String, (String, OracleQuorumPolicy)>,
    /// Optional per-tool monetary parameter key overrides: `tool_name -> dotted_key`.
    pub amount_param_keys: BTreeMap<String, String>,
    /// Optional forced prefix in single-server mode (`<prefix>__<tool_name>`).
    pub force_server_prefix: Option<String>,
    /// Maximum accepted NDJSON line length in bytes for [`ReferenceMonitorProxy::serve_io`].
    pub max_line_bytes: usize,
    /// `ttlMs` advertised in `2026-07-28` `server/discover` responses.
    pub discovery_ttl_ms: u64,
    /// Downstream server name advertised in `initialize` and `server/discover`.
    pub server_name: String,
    /// Downstream server version advertised in `initialize` and `server/discover`.
    pub server_version: String,
    /// When `false` (default), rejects any upstream MRTR `resultType == "input_required"`
    /// response fail-closed across all `UpstreamBackend` implementations.
    pub allow_mrtr_input_required: bool,
}

impl Default for ReferenceMonitorConfig {
    fn default() -> Self {
        Self {
            lockfile: None,
            fail_closed_on_unpinned: false,
            enforcement_mode: EnforcementMode::Enforce,
            schema_limits: SchemaLimits::default(),
            transport_medium: "mcp-sidecar".to_owned(),
            allow_policy_declassification: false,
            oracle_policies: BTreeMap::new(),
            amount_param_keys: BTreeMap::new(),
            force_server_prefix: None,
            max_line_bytes: MAX_MCP_LINE_BYTES,
            discovery_ttl_ms: DEFAULT_DISCOVERY_TTL_MS,
            server_name: MCP_SERVER_NAME.to_owned(),
            server_version: MCP_SERVER_VERSION.to_owned(),
            allow_mrtr_input_required: false,
        }
    }
}

/// Drop-in MCP Reference Monitor Proxy composing Invariants I1–I7 (with optional I7 gates
/// configured on [`crate::SessionBudgetPolicy`]) across 1 or N upstream backends.
#[derive(Debug)]
pub struct ReferenceMonitorProxy {
    node: Arc<DaemonNode>,
    upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>>,
    registry: Mutex<DescriptorRegistry>,
    lockfile: Option<McpLockfile>,
    fail_closed_on_unpinned: bool,
    enforcement_mode: EnforcementMode,
    schema_limits: SchemaLimits,
    lease_ledger: Arc<SessionLeaseLedger>,
    receipt_journal: Arc<CausalReceiptJournal>,
    default_auth: Option<Arc<dyn AuthContextProvider>>,
    transport_medium: String,
    allow_policy_declassification: bool,
    oracle_policies: BTreeMap<String, (String, OracleQuorumPolicy)>,
    amount_param_keys: BTreeMap<String, String>,
    max_line_bytes: usize,
    discovery_ttl_ms: u64,
    server_name: String,
    server_version: String,
    allow_mrtr_input_required: bool,
}

impl ReferenceMonitorProxy {
    /// Construct a new [`ReferenceMonitorProxy`] over one or more [`UpstreamBackend`] instances.
    ///
    /// Automatically selects unprefixed single-server naming when `upstreams.len() <= 1`
    /// (unless `config.force_server_prefix` is set) and deterministic `<server_id>__<tool_name>`
    /// multi-server aggregation when `upstreams.len() > 1`.
    pub fn new(
        node: Arc<DaemonNode>,
        upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>>,
        lease_ledger: Arc<SessionLeaseLedger>,
        receipt_journal: Arc<CausalReceiptJournal>,
        default_auth: Option<Arc<dyn AuthContextProvider>>,
        config: ReferenceMonitorConfig,
    ) -> Result<Self, GuardError> {
        for (server_id, backend) in &upstreams {
            validate_server_id(server_id)?;
            if backend.server_id() != server_id {
                return Err(GuardError::Protocol(format!(
                    "upstream map key '{server_id}' does not match backend server_id '{}'",
                    backend.server_id()
                )));
            }
        }
        if let Some(ref lf) = config.lockfile {
            lf.validate()?;
        }

        let registry = if upstreams.len() > 1 {
            DescriptorRegistry::multi_server()
        } else if let Some(ref prefix) = config.force_server_prefix {
            DescriptorRegistry::single_server_with_prefix(prefix)?
        } else {
            DescriptorRegistry::single_server()
        };

        Ok(Self {
            node,
            upstreams,
            registry: Mutex::new(registry),
            lockfile: config.lockfile,
            fail_closed_on_unpinned: config.fail_closed_on_unpinned,
            enforcement_mode: config.enforcement_mode,
            schema_limits: config.schema_limits,
            lease_ledger,
            receipt_journal,
            default_auth,
            transport_medium: config.transport_medium,
            allow_policy_declassification: config.allow_policy_declassification,
            oracle_policies: config.oracle_policies,
            amount_param_keys: config.amount_param_keys,
            max_line_bytes: config.max_line_bytes,
            discovery_ttl_ms: config.discovery_ttl_ms,
            server_name: config.server_name,
            server_version: config.server_version,
            allow_mrtr_input_required: config.allow_mrtr_input_required,
        })
    }

    /// Borrow the backing [`DaemonNode`].
    #[must_use]
    pub const fn node(&self) -> &Arc<DaemonNode> {
        &self.node
    }

    /// Borrow the backing [`SessionLeaseLedger`].
    #[must_use]
    pub const fn lease_ledger(&self) -> &Arc<SessionLeaseLedger> {
        &self.lease_ledger
    }

    /// Borrow the backing [`CausalReceiptJournal`].
    #[must_use]
    pub const fn receipt_journal(&self) -> &Arc<CausalReceiptJournal> {
        &self.receipt_journal
    }

    /// Return the configured [`EnforcementMode`].
    #[must_use]
    pub const fn enforcement_mode(&self) -> EnforcementMode {
        self.enforcement_mode
    }

    /// Return deterministically sorted upstream server identifiers.
    #[must_use]
    pub fn upstream_ids(&self) -> Vec<String> {
        self.upstreams.keys().cloned().collect()
    }

    /// Return a cloned snapshot of the current [`DescriptorRegistry`].
    pub fn registry_snapshot(&self) -> Result<DescriptorRegistry, GuardError> {
        let guard = self
            .registry
            .lock()
            .map_err(|_| GuardError::Protocol("descriptor registry lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    /// Gracefully shut down all registered upstream backends in deterministic order.
    pub async fn shutdown_all(&self) -> Result<(), GuardError> {
        let mut first_err: Option<GuardError> = None;
        for backend in self.upstreams.values() {
            if let Err(err) = backend.shutdown().await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Discover and reconcile tools from a single upstream server (`server_id`).
    ///
    /// Validates every discovered tool's `inputSchema` (and optional `outputSchema`) via
    /// [`validate_json_schema_definition`] before updating [`DescriptorRegistry`], then pins
    /// or quarantines descriptors against the configured [`McpLockfile`] / runtime commitments
    /// (Invariants I1 and I2).
    pub async fn reconcile_server(&self, server_id: &str) -> Result<ReconcileReport, GuardError> {
        let backend = self
            .upstreams
            .get(server_id)
            .ok_or_else(|| GuardError::Protocol(format!("unknown upstream server '{server_id}'")))?
            .clone();

        let discovered = backend.list_tools().await?;
        for desc in &discovered {
            validate_json_schema_definition(&desc.input_schema, self.schema_limits)?;
            if let Some(ref out_schema) = desc.output_schema {
                validate_json_schema_definition(out_schema, self.schema_limits)?;
            }
        }

        let mut guard = self
            .registry
            .lock()
            .map_err(|_| GuardError::Protocol("descriptor registry lock poisoned".to_owned()))?;
        guard.reconcile_tools(
            server_id,
            discovered,
            self.lockfile.as_ref(),
            self.fail_closed_on_unpinned,
        )
    }

    /// Discover and reconcile tools across all registered upstream servers in deterministic order.
    pub async fn reconcile_all(&self) -> Result<Vec<ReconcileReport>, GuardError> {
        let server_ids: Vec<String> = self.upstreams.keys().cloned().collect();
        let mut reports = Vec::with_capacity(server_ids.len());
        for server_id in server_ids {
            reports.push(self.reconcile_server(&server_id).await?);
        }
        Ok(reports)
    }

    /// Process a single NDJSON JSON-RPC 2.0 request line, returning `None` for notifications.
    pub async fn handle_jsonrpc_line(&self, line: &str) -> Option<String> {
        if line.len() > self.max_line_bytes {
            return Some(
                jsonrpc_err(
                    Value::Null,
                    -32600,
                    format!(
                        "JSON-RPC frame length ({}) exceeds max_line_bytes ({})",
                        line.len(),
                        self.max_line_bytes
                    ),
                )
                .to_string(),
            );
        }
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(
                    jsonrpc_err(Value::Null, -32700, format!("parse error: {err}")).to_string(),
                );
            }
        };
        self.handle_jsonrpc_value(parsed)
            .await
            .map(|resp| resp.to_string())
    }

    /// Process a parsed JSON-RPC 2.0 value, returning `None` for notifications.
    ///
    /// Rejects JSON-RPC batch arrays and `null` request IDs fail-closed (`-32600`).
    pub async fn handle_jsonrpc_value(&self, req: Value) -> Option<Value> {
        let mut obj = match req {
            Value::Array(_) => {
                return Some(jsonrpc_err(
                    Value::Null,
                    -32600,
                    "JSON-RPC batch arrays are not permitted",
                ));
            }
            Value::Object(map) => map,
            _ => {
                return Some(jsonrpc_err(
                    Value::Null,
                    -32600,
                    "JSON-RPC request must be a JSON object",
                ));
            }
        };

        let jsonrpc_ver = obj.get("jsonrpc").and_then(Value::as_str);
        if jsonrpc_ver != Some("2.0") {
            return Some(jsonrpc_err(
                Value::Null,
                -32600,
                "invalid or missing jsonrpc version (expected \"2.0\")",
            ));
        }

        // JSON-RPC notifications omit the `id` member completely and receive no response.
        let Some(id) = obj.remove("id") else {
            if let Some(method) = obj.get("method").and_then(Value::as_str) {
                debug!(method, "handled MCP JSON-RPC notification");
            }
            return None;
        };

        // Reject `null` and non-scalar request IDs per MCP framing hygiene.
        if id.is_null() || !(id.is_string() || id.is_number()) {
            return Some(jsonrpc_err(
                Value::Null,
                -32600,
                "JSON-RPC request id must be a non-null string or number",
            ));
        }

        let Some(method) = obj
            .get("method")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            return Some(jsonrpc_err(id, -32600, "missing string field 'method'"));
        };

        let params = obj.remove("params");
        let caller_era = detect_caller_era(params.as_ref());

        match method.as_str() {
            "initialize" => Some(self.handle_initialize(id, params.as_ref())),
            "server/discover" => Some(self.handle_server_discover(id)),
            "tools/list" => Some(self.handle_tools_list(id, caller_era)),
            "tools/call" => Some(self.handle_tools_call(id, params, caller_era).await),
            other => Some(jsonrpc_err(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    fn handle_initialize(&self, id: Value, params: Option<&Value>) -> Value {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        let negotiated = match requested {
            Some("2025-11-25") => ProtocolEra::Stateful2025_11_25.as_version_str(),
            _ => ProtocolEra::Legacy2024_11_05.as_version_str(),
        };

        jsonrpc_ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": true
                    }
                },
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version
                }
            }),
        )
    }

    fn handle_server_discover(&self, id: Value) -> Value {
        let (verified_tools, verified_count, quarantined_count) = match self.registry.lock() {
            Ok(reg) => (
                reg.list_verified_descriptors(),
                reg.verified_count(),
                reg.quarantined_count(),
            ),
            Err(_) => {
                return jsonrpc_err(id, -32603, "descriptor registry lock poisoned");
            }
        };

        let tools_json: Vec<Value> = verified_tools
            .iter()
            .map(serialize_tool_descriptor)
            .collect();
        let upstream_ids: Vec<&str> = self.upstreams.keys().map(String::as_str).collect();

        jsonrpc_ok(
            id,
            json!({
                "resultType": "complete",
                "cacheScope": "private",
                "ttlMs": self.discovery_ttl_ms,
                "protocolVersion": ProtocolEra::Stateless2026_07_28.as_version_str(),
                "capabilities": {
                    "tools": {
                        "listChanged": true,
                        "verifiedCount": verified_count,
                        "quarantinedCount": quarantined_count
                    }
                },
                "tools": tools_json,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": ProtocolEra::Stateless2026_07_28.as_version_str(),
                    "io.modelcontextprotocol/serverInfo": {
                        "name": self.server_name,
                        "version": self.server_version,
                        "upstreams": upstream_ids,
                        "enforcementMode": self.enforcement_mode
                    }
                }
            }),
        )
    }

    fn handle_tools_list(&self, id: Value, caller_era: ProtocolEra) -> Value {
        let descriptors = match self.registry.lock() {
            Ok(reg) => reg.list_verified_descriptors(),
            Err(_) => {
                return jsonrpc_err(id, -32603, "descriptor registry lock poisoned");
            }
        };

        let tools_json: Vec<Value> = descriptors.iter().map(serialize_tool_descriptor).collect();
        let mut result = Map::new();
        result.insert("tools".to_owned(), Value::Array(tools_json));
        if caller_era.is_stateless_2026() {
            result.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
            result.insert("cacheScope".to_owned(), Value::String("private".to_owned()));
        }
        jsonrpc_ok(id, Value::Object(result))
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_tools_call(
        &self,
        id: Value,
        params: Option<Value>,
        caller_era: ProtocolEra,
    ) -> Value {
        let is_2026 = caller_era.is_stateless_2026();
        let now = self.node.shared_context().clock.now_unix_secs();

        let Some(mut params_obj) = params.and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        }) else {
            return jsonrpc_err(id, -32602, "tools/call params must be a JSON object");
        };

        let Some(qualified_name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            return jsonrpc_err(id, -32602, "tools/call missing string field 'name'");
        };

        let mut arguments = params_obj
            .remove("arguments")
            .unwrap_or_else(|| Value::Object(Map::new()));
        let caller_meta = params_obj.remove("_meta");

        // 1. Strip `_mesh` envelope (either at `params._mesh` or `arguments._mesh`)
        //    BEFORE schema validation or upstream forwarding.
        let inline_mesh_val = params_obj.remove("_mesh").or_else(|| {
            arguments
                .as_object_mut()
                .and_then(|arg_map| arg_map.remove("_mesh"))
        });
        let has_inline_mesh = inline_mesh_val.is_some();

        let explicit_lease_nonce = match extract_explicit_lease_nonce(caller_meta.as_ref()) {
            Ok(nonce_opt) => nonce_opt,
            Err(msg) => return jsonrpc_err(id, -32602, msg),
        };
        let state_progress_digest = match extract_state_progress_digest(caller_meta.as_ref()) {
            Ok(digest_opt) => digest_opt,
            Err(msg) => return jsonrpc_err(id, -32602, msg),
        };

        let auth_ctx = match self.resolve_auth_context(inline_mesh_val, &qualified_name, &arguments)
        {
            Ok(ctx) => ctx,
            Err(msg) => return jsonrpc_err(id, -32602, msg),
        };

        // Compute canonical request and arguments digests for causal receipt binding (I6)
        // and Invariant I7 behavioral continuity fingerprinting.
        let args_cid = match canonical_json_cid(&arguments) {
            Ok(cid) => cid,
            Err(err) => {
                return jsonrpc_err(
                    id,
                    -32602,
                    format!("failed to canonicalize tools/call arguments payload: {err}"),
                );
            }
        };
        let request_envelope = json!({
            "name": qualified_name,
            "arguments": arguments
        });
        let request_cid = match canonical_json_cid(&request_envelope) {
            Ok(cid) => cid,
            Err(err) => {
                return jsonrpc_err(
                    id,
                    -32602,
                    format!("failed to canonicalize tools/call request payload: {err}"),
                );
            }
        };

        // 2. Lookup `(server_id, raw_tool_name)` and verify Invariant I1 pin state.
        let registered = match self.registry.lock() {
            Ok(reg) => reg.get(&qualified_name).cloned(),
            Err(_) => {
                return jsonrpc_err(id, -32603, "descriptor registry lock poisoned");
            }
        };

        let Some(reg_tool) = registered else {
            let snap = self.lease_ledger.snapshot();
            let _ = self.append_receipt(PendingReceipt {
                timestamp_unix_secs: now,
                server_id: String::new(),
                tool_name: qualified_name.clone(),
                interface_cid: None,
                request_cid,
                response_cid: None,
                outcome: ReceiptOutcomeKind::Deny,
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::PolicyForbid),
                fired_policies: Vec::new(),
                diagnostics: vec![format!("unknown-tool:{qualified_name}")],
                lease_snapshot: snap,
            });
            return jsonrpc_err(
                id,
                -32602,
                format!("unknown guarded tool '{qualified_name}'"),
            );
        };

        let server_id = reg_tool.server_id.clone();
        let raw_tool_name = reg_tool.upstream_name.clone();

        let mut audit_would_deny = false;
        let mut audit_diagnostics: Vec<String> = Vec::new();

        let (interface_cid, verified_descriptor, effective_annotations) = match reg_tool.state {
            ToolPinState::Verified {
                interface_cid,
                descriptor,
                effective_annotations,
            } => (
                Some(interface_cid),
                Some(*descriptor),
                effective_annotations,
            ),
            ToolPinState::Quarantined {
                reason,
                observed_cid,
                expected_cid,
            } => {
                if self.enforcement_mode == EnforcementMode::Enforce {
                    let snap = self.lease_ledger.snapshot();
                    let committed = match self.append_receipt(PendingReceipt {
                        timestamp_unix_secs: now,
                        server_id: server_id.clone(),
                        tool_name: qualified_name.clone(),
                        interface_cid: observed_cid,
                        request_cid,
                        response_cid: None,
                        outcome: ReceiptOutcomeKind::Quarantined,
                        decision: DecisionKind::Deny,
                        deny_reason: Some(DenyReason::PolicyForbid),
                        fired_policies: Vec::new(),
                        diagnostics: vec![reason.clone()],
                        lease_snapshot: snap.clone(),
                    }) {
                        Ok(c) => c,
                        Err(err) => {
                            return jsonrpc_err(
                                id,
                                -32603,
                                format!("causal receipt journal write failed: {err}"),
                            );
                        }
                    };
                    let mut extra = Map::new();
                    if let Some(exp) = expected_cid {
                        extra.insert(
                            "expectedInterfaceCid".to_owned(),
                            Value::String(exp.to_hex()),
                        );
                    }
                    return mcp_error_tool_result(
                        id,
                        format!("Tool '{qualified_name}' is quarantined: {reason}"),
                        ReceiptOutcomeKind::Quarantined,
                        DecisionKind::Deny,
                        Some(DenyReason::PolicyForbid),
                        &committed,
                        observed_cid,
                        &[],
                        &[reason],
                        &snap,
                        self.enforcement_mode,
                        is_2026,
                        extra,
                    );
                }
                audit_would_deny = true;
                audit_diagnostics.push(format!("audit-quarantined: {reason}"));
                (observed_cid, None, EffectiveAnnotations::default())
            }
        };

        // 3. Validate arguments against pinned `inputSchema` (Invariant I2 + SEP-1303 feedback).
        if let Some(ref desc) = verified_descriptor
            && let Err(schema_err) =
                validate_json_against_schema(&desc.input_schema, &arguments, self.schema_limits)
        {
            let snap = self.lease_ledger.snapshot();
            let err_msg = schema_err.to_string();
            let committed = match self.append_receipt(PendingReceipt {
                timestamp_unix_secs: now,
                server_id: server_id.clone(),
                tool_name: qualified_name.clone(),
                interface_cid,
                request_cid,
                response_cid: None,
                outcome: ReceiptOutcomeKind::SchemaInvalid,
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::PolicyForbid),
                fired_policies: Vec::new(),
                diagnostics: vec![err_msg.clone()],
                lease_snapshot: snap.clone(),
            }) {
                Ok(c) => c,
                Err(err) => {
                    return jsonrpc_err(
                        id,
                        -32603,
                        format!("causal receipt journal write failed: {err}"),
                    );
                }
            };
            let mut extra = Map::new();
            extra.insert("validationError".to_owned(), Value::String(err_msg.clone()));
            return mcp_error_tool_result(
                id,
                format!("Invalid arguments for tool '{qualified_name}': {err_msg}"),
                ReceiptOutcomeKind::SchemaInvalid,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
                &committed,
                interface_cid,
                &[],
                &[err_msg],
                &snap,
                self.enforcement_mode,
                is_2026,
                extra,
            );
        }

        // 4. Lossless structural argument projection (Invariant I3; fail-closed on truncation).
        let amount_param_key = self
            .amount_param_keys
            .get(&qualified_name)
            .or_else(|| self.amount_param_keys.get(&raw_tool_name))
            .map(String::as_str);
        let projected = match try_project_arguments_for_policy(
            &arguments,
            amount_param_key,
            self.schema_limits,
        ) {
            Ok(p) => p,
            Err(proj_err) => {
                let snap = self.lease_ledger.snapshot();
                let err_msg = proj_err.to_string();
                let committed = match self.append_receipt(PendingReceipt {
                    timestamp_unix_secs: now,
                    server_id: server_id.clone(),
                    tool_name: qualified_name.clone(),
                    interface_cid,
                    request_cid,
                    response_cid: None,
                    outcome: ReceiptOutcomeKind::SchemaInvalid,
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::PolicyForbid),
                    fired_policies: Vec::new(),
                    diagnostics: vec![err_msg.clone()],
                    lease_snapshot: snap.clone(),
                }) {
                    Ok(c) => c,
                    Err(err) => {
                        return jsonrpc_err(
                            id,
                            -32603,
                            format!("causal receipt journal write failed: {err}"),
                        );
                    }
                };
                return mcp_error_tool_result(
                    id,
                    format!("Argument projection rejected (fail-closed): {err_msg}"),
                    ReceiptOutcomeKind::SchemaInvalid,
                    DecisionKind::Deny,
                    Some(DenyReason::PolicyForbid),
                    &committed,
                    interface_cid,
                    &[],
                    &[err_msg],
                    &snap,
                    self.enforcement_mode,
                    is_2026,
                    Map::new(),
                );
            }
        };

        // 5. Verify optional/required OracleQuorumReport, snapshot SessionLeaseLedger,
        //    build v2 AppPolicyContext, and evaluate via `DaemonNode::evaluate_local_bundle` (I5).
        let oracle_attrs = match self.verify_oracle_for_tool(
            &qualified_name,
            &raw_tool_name,
            auth_ctx.oracle_report.as_ref(),
            now,
        ) {
            Ok(attrs) => attrs,
            Err(oracle_msg) => {
                let snap = self.lease_ledger.snapshot();
                if self.enforcement_mode == EnforcementMode::Enforce {
                    let committed = match self.append_receipt(PendingReceipt {
                        timestamp_unix_secs: now,
                        server_id: server_id.clone(),
                        tool_name: qualified_name.clone(),
                        interface_cid,
                        request_cid,
                        response_cid: None,
                        outcome: ReceiptOutcomeKind::Deny,
                        decision: DecisionKind::Deny,
                        deny_reason: Some(DenyReason::PolicyForbid),
                        fired_policies: Vec::new(),
                        diagnostics: vec![oracle_msg.clone()],
                        lease_snapshot: snap.clone(),
                    }) {
                        Ok(c) => c,
                        Err(err) => {
                            return jsonrpc_err(
                                id,
                                -32603,
                                format!("causal receipt journal write failed: {err}"),
                            );
                        }
                    };
                    return mcp_error_tool_result(
                        id,
                        format!("Oracle verification failed for '{qualified_name}': {oracle_msg}"),
                        ReceiptOutcomeKind::Deny,
                        DecisionKind::Deny,
                        Some(DenyReason::PolicyForbid),
                        &committed,
                        interface_cid,
                        &[],
                        &[oracle_msg],
                        &snap,
                        self.enforcement_mode,
                        is_2026,
                        Map::new(),
                    );
                }
                audit_would_deny = true;
                audit_diagnostics.push(format!("audit-oracle-denied: {oracle_msg}"));
                (String::new(), false, 0, 0)
            }
        };

        let pre_snapshot = self.lease_ledger.snapshot();
        let (besov_peak_q16, cascade_chirality_q16) =
            self.lease_ledger.dyadic_banach_metrics().unwrap_or((0, 0));
        let hour_utc = ((now % 86_400) / 3_600) as i64;
        let mut app_ctx = AppPolicyContext {
            tool_name: qualified_name.clone(),
            hour_utc,
            transport_medium: self.transport_medium.clone(),
            oracle_feed_id: oracle_attrs.0,
            oracle_verified: oracle_attrs.1,
            oracle_signer_count: oracle_attrs.2,
            oracle_value_i64: oracle_attrs.3,
            server_id: server_id.clone(),
            interface_cid: interface_cid.map(|c| c.to_hex()).unwrap_or_default(),
            read_only_hint: effective_annotations.read_only,
            destructive_hint: effective_annotations.destructive,
            idempotent_hint: effective_annotations.idempotent,
            open_world_hint: effective_annotations.open_world,
            session_call_count: pre_snapshot.session_call_count(),
            session_spend_cents: pre_snapshot.session_spend_cents(),
            session_tainted: pre_snapshot.session_tainted(),
            besov_peak_q16,
            cascade_chirality_q16,
            ..AppPolicyContext::default()
        };
        projected.apply_to_context(&mut app_ctx);

        let (receipt_frame, channel_binding_mismatch, _permitted_epoch) =
            self.node.evaluate_local_bundle(
                &auth_ctx.binding,
                &auth_ctx.meta,
                &auth_ctx.bundle,
                Some(&app_ctx),
            );

        let policy_permitted =
            receipt_frame.decision == DecisionKind::Permit && !channel_binding_mismatch;
        let fired_policies = receipt_frame.cedar_receipt.fired_policies.clone();
        let mut diagnostics = receipt_frame.cedar_receipt.diagnostics.clone();
        if channel_binding_mismatch {
            diagnostics.push("channel-binding-mismatch".to_owned());
        }
        diagnostics.extend(audit_diagnostics);

        if !policy_permitted {
            let deny_reason = receipt_frame.deny_reason.or(Some(DenyReason::PolicyForbid));
            if self.enforcement_mode == EnforcementMode::Enforce {
                let committed = match self.append_receipt(PendingReceipt {
                    timestamp_unix_secs: now,
                    server_id: server_id.clone(),
                    tool_name: qualified_name.clone(),
                    interface_cid,
                    request_cid,
                    response_cid: None,
                    outcome: ReceiptOutcomeKind::Deny,
                    decision: DecisionKind::Deny,
                    deny_reason,
                    fired_policies: fired_policies.clone(),
                    diagnostics: diagnostics.clone(),
                    lease_snapshot: pre_snapshot.clone(),
                }) {
                    Ok(c) => c,
                    Err(err) => {
                        return jsonrpc_err(
                            id,
                            -32603,
                            format!("causal receipt journal write failed: {err}"),
                        );
                    }
                };
                return mcp_error_tool_result(
                    id,
                    format!(
                        "Denied ({deny_reason:?}): fired={fired_policies:?} diagnostics={diagnostics:?}"
                    ),
                    ReceiptOutcomeKind::Deny,
                    DecisionKind::Deny,
                    deny_reason,
                    &committed,
                    interface_cid,
                    &fired_policies,
                    &diagnostics,
                    &pre_snapshot,
                    self.enforcement_mode,
                    is_2026,
                    Map::new(),
                );
            }
            audit_would_deny = true;
            diagnostics.push(format!("audit-policy-denied:{deny_reason:?}"));
        }

        // 6. Pre-commit reserve an affine `ExecutionLease` in `SessionLeaseLedger` (Invariants I4 & optional I7).
        //    Only derive an at-most-once replay nonce from explicit `_meta["daemonMesh/leaseNonceHex"]`
        //    or an inline `_mesh.meta.request_id` so synthetic `StaticAuthContextProvider` IDs
        //    starting at 1 do not collide against persisted `consumed_nonces` across restarts.
        let lease_nonce = explicit_lease_nonce.or_else(|| {
            has_inline_mesh
                .then(|| derive_lease_nonce(&server_id, &qualified_name, auth_ctx.meta.request_id))
        });
        let declassified_by_policy = self.allow_policy_declassification
            && policy_permitted
            && pre_snapshot.session_tainted();

        let lease_req = LeaseRequest {
            server_id: server_id.clone(),
            tool_name: qualified_name.clone(),
            spend_cents: projected.amount_cents,
            open_world: effective_annotations.open_world,
            read_only: effective_annotations.read_only,
            declassified_by_policy,
            lease_nonce,
            explicit_sensitivity: None,
            args_cid: Some(args_cid),
            state_progress_digest,
        };

        let active_lease = match self.lease_ledger.reserve(&lease_req) {
            Ok(lease) => Some(lease),
            Err(denial) => {
                let deny_reason = Some(denial.to_deny_reason());
                let denial_msg = format!("{}: {denial}", denial.as_str());
                diagnostics.push(denial_msg.clone());
                if self.enforcement_mode == EnforcementMode::Enforce {
                    let snap = self.lease_ledger.snapshot();
                    let committed = match self.append_receipt(PendingReceipt {
                        timestamp_unix_secs: now,
                        server_id: server_id.clone(),
                        tool_name: qualified_name.clone(),
                        interface_cid,
                        request_cid,
                        response_cid: None,
                        outcome: ReceiptOutcomeKind::LeaseDenied,
                        decision: DecisionKind::Deny,
                        deny_reason,
                        fired_policies: fired_policies.clone(),
                        diagnostics: diagnostics.clone(),
                        lease_snapshot: snap.clone(),
                    }) {
                        Ok(c) => c,
                        Err(err) => {
                            return jsonrpc_err(
                                id,
                                -32603,
                                format!("causal receipt journal write failed: {err}"),
                            );
                        }
                    };
                    return mcp_error_tool_result(
                        id,
                        format!("Session lease denied for '{qualified_name}': {denial_msg}"),
                        ReceiptOutcomeKind::LeaseDenied,
                        DecisionKind::Deny,
                        deny_reason,
                        &committed,
                        interface_cid,
                        &fired_policies,
                        &diagnostics,
                        &snap,
                        self.enforcement_mode,
                        is_2026,
                        Map::new(),
                    );
                }
                audit_would_deny = true;
                None
            }
        };

        // 7 & 8. Forward to upstream backend, check optional `outputSchema`, elevate sensitivity,
        //        and append final causal receipt (`Permit`, `AuditWouldDeny`, `UpstreamError`, or `Timeout`).
        let Some(backend) = self.upstreams.get(&server_id).cloned() else {
            let post_snapshot =
                self.finalize_lease(active_lease, &qualified_name, effective_annotations);
            let msg = format!("upstream backend '{server_id}' no longer registered");
            diagnostics.push(msg.clone());
            let committed = match self.append_receipt(PendingReceipt {
                timestamp_unix_secs: now,
                server_id,
                tool_name: qualified_name,
                interface_cid,
                request_cid,
                response_cid: None,
                outcome: ReceiptOutcomeKind::UpstreamError,
                decision: DecisionKind::Deny,
                deny_reason: Some(DenyReason::PolicyForbid),
                fired_policies: fired_policies.clone(),
                diagnostics: diagnostics.clone(),
                lease_snapshot: post_snapshot.clone(),
            }) {
                Ok(c) => c,
                Err(err) => {
                    return jsonrpc_err(
                        id,
                        -32603,
                        format!("causal receipt journal write failed: {err}"),
                    );
                }
            };
            return mcp_error_tool_result(
                id,
                msg,
                ReceiptOutcomeKind::UpstreamError,
                DecisionKind::Deny,
                Some(DenyReason::PolicyForbid),
                &committed,
                interface_cid,
                &fired_policies,
                &diagnostics,
                &post_snapshot,
                self.enforcement_mode,
                is_2026,
                Map::new(),
            );
        };

        let forward_meta = sanitize_forward_meta(caller_meta);
        match backend
            .call_tool(raw_tool_name, arguments, forward_meta)
            .await
        {
            Ok(mut upstream_result) => {
                let response_cid = canonical_json_cid(&upstream_result).ok();
                let post_snapshot =
                    self.finalize_lease(active_lease, &qualified_name, effective_annotations);

                // Block unapproved modern MRTR reverse-call responses (`resultType == "input_required"`)
                // across ALL `UpstreamBackend` implementations (HTTP, stdio, or custom backends).
                if upstream_result.get("resultType").and_then(Value::as_str)
                    == Some("input_required")
                    && !self.allow_mrtr_input_required
                {
                    let err_msg = format!(
                        "upstream '{server_id}' tool '{qualified_name}' returned MRTR resultType 'input_required', denied by reference monitor reverse-call policy"
                    );
                    diagnostics.push(err_msg.clone());
                    if self.enforcement_mode == EnforcementMode::Enforce {
                        let committed = match self.append_receipt(PendingReceipt {
                            timestamp_unix_secs: now,
                            server_id: server_id.clone(),
                            tool_name: qualified_name.clone(),
                            interface_cid,
                            request_cid,
                            response_cid,
                            outcome: ReceiptOutcomeKind::Deny,
                            decision: DecisionKind::Deny,
                            deny_reason: Some(DenyReason::PolicyForbid),
                            fired_policies: fired_policies.clone(),
                            diagnostics: diagnostics.clone(),
                            lease_snapshot: post_snapshot.clone(),
                        }) {
                            Ok(c) => c,
                            Err(err) => {
                                return jsonrpc_err(
                                    id,
                                    -32603,
                                    format!("causal receipt journal write failed: {err}"),
                                );
                            }
                        };
                        return mcp_error_tool_result(
                            id,
                            err_msg,
                            ReceiptOutcomeKind::Deny,
                            DecisionKind::Deny,
                            Some(DenyReason::PolicyForbid),
                            &committed,
                            interface_cid,
                            &fired_policies,
                            &diagnostics,
                            &post_snapshot,
                            self.enforcement_mode,
                            is_2026,
                            Map::new(),
                        );
                    }
                    audit_would_deny = true;
                }

                // Validate optional `outputSchema` against `structuredContent` when present.
                if let Some(ref desc) = verified_descriptor
                    && let Some(ref out_schema) = desc.output_schema
                    && let Some(structured) = upstream_result.get("structuredContent")
                    && let Err(out_err) =
                        validate_json_against_schema(out_schema, structured, self.schema_limits)
                {
                    let err_msg =
                        format!("upstream structuredContent failed outputSchema: {out_err}");
                    diagnostics.push(err_msg.clone());
                    if self.enforcement_mode == EnforcementMode::Enforce {
                        let committed = match self.append_receipt(PendingReceipt {
                            timestamp_unix_secs: now,
                            server_id: server_id.clone(),
                            tool_name: qualified_name.clone(),
                            interface_cid,
                            request_cid,
                            response_cid,
                            outcome: ReceiptOutcomeKind::SchemaInvalid,
                            decision: DecisionKind::Deny,
                            deny_reason: Some(DenyReason::PolicyForbid),
                            fired_policies: fired_policies.clone(),
                            diagnostics: diagnostics.clone(),
                            lease_snapshot: post_snapshot.clone(),
                        }) {
                            Ok(c) => c,
                            Err(err) => {
                                return jsonrpc_err(
                                    id,
                                    -32603,
                                    format!("causal receipt journal write failed: {err}"),
                                );
                            }
                        };
                        return mcp_error_tool_result(
                            id,
                            err_msg,
                            ReceiptOutcomeKind::SchemaInvalid,
                            DecisionKind::Deny,
                            Some(DenyReason::PolicyForbid),
                            &committed,
                            interface_cid,
                            &fired_policies,
                            &diagnostics,
                            &post_snapshot,
                            self.enforcement_mode,
                            is_2026,
                            Map::new(),
                        );
                    }
                    audit_would_deny = true;
                }

                let outcome = if audit_would_deny {
                    ReceiptOutcomeKind::AuditWouldDeny
                } else {
                    ReceiptOutcomeKind::Permit
                };
                let recorded_decision = if audit_would_deny {
                    DecisionKind::Deny
                } else {
                    DecisionKind::Permit
                };
                let recorded_deny_reason = if audit_would_deny {
                    receipt_frame.deny_reason.or(Some(DenyReason::PolicyForbid))
                } else {
                    None
                };

                let committed = match self.append_receipt(PendingReceipt {
                    timestamp_unix_secs: now,
                    server_id,
                    tool_name: qualified_name,
                    interface_cid,
                    request_cid,
                    response_cid,
                    outcome,
                    decision: recorded_decision,
                    deny_reason: recorded_deny_reason,
                    fired_policies: fired_policies.clone(),
                    diagnostics: diagnostics.clone(),
                    lease_snapshot: post_snapshot.clone(),
                }) {
                    Ok(c) => c,
                    Err(err) => {
                        return jsonrpc_err(
                            id,
                            -32603,
                            format!("causal receipt journal write failed: {err}"),
                        );
                    }
                };

                attach_monitor_meta(
                    &mut upstream_result,
                    outcome,
                    recorded_decision,
                    recorded_deny_reason,
                    &committed,
                    interface_cid,
                    &fired_policies,
                    &diagnostics,
                    &post_snapshot,
                    self.enforcement_mode,
                    is_2026,
                );
                jsonrpc_ok(id, upstream_result)
            }
            Err(upstream_err) => {
                let post_snapshot =
                    self.finalize_lease(active_lease, &qualified_name, effective_annotations);
                let err_str = upstream_err.to_string();
                let outcome = classify_upstream_error(&err_str);
                diagnostics.push(err_str.clone());
                let committed = match self.append_receipt(PendingReceipt {
                    timestamp_unix_secs: now,
                    server_id,
                    tool_name: qualified_name.clone(),
                    interface_cid,
                    request_cid,
                    response_cid: None,
                    outcome,
                    decision: DecisionKind::Deny,
                    deny_reason: Some(DenyReason::PolicyForbid),
                    fired_policies: fired_policies.clone(),
                    diagnostics: diagnostics.clone(),
                    lease_snapshot: post_snapshot.clone(),
                }) {
                    Ok(c) => c,
                    Err(err) => {
                        return jsonrpc_err(
                            id,
                            -32603,
                            format!("causal receipt journal write failed: {err}"),
                        );
                    }
                };
                mcp_error_tool_result(
                    id,
                    format!("Upstream backend error for '{qualified_name}': {err_str}"),
                    outcome,
                    DecisionKind::Deny,
                    Some(DenyReason::PolicyForbid),
                    &committed,
                    interface_cid,
                    &fired_policies,
                    &diagnostics,
                    &post_snapshot,
                    self.enforcement_mode,
                    is_2026,
                    Map::new(),
                )
            }
        }
    }

    fn resolve_auth_context(
        &self,
        inline_mesh_val: Option<Value>,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<ResolvedAuthContext, String> {
        match inline_mesh_val {
            Some(mesh_val) => {
                let mesh_auth: McpMeshAuth = serde_json::from_value(mesh_val)
                    .map_err(|e| format!("invalid _mesh envelope: {e}"))?;
                mesh_auth
                    .decode()
                    .map_err(|e| format!("failed to decode _mesh: {e}"))
            }
            None => match &self.default_auth {
                Some(provider) => provider
                    .resolve(tool_name, arguments)
                    .map_err(|e| format!("default AuthContextProvider failed: {e}")),
                None => Err(
                    "missing _mesh authorization envelope and no default AuthContextProvider configured"
                        .to_owned(),
                ),
            },
        }
    }

    fn verify_oracle_for_tool(
        &self,
        qualified_name: &str,
        raw_tool_name: &str,
        oracle_report: Option<&mesh_oracle::OracleQuorumReport>,
        now: u64,
    ) -> Result<(String, bool, i64, i64), String> {
        let configured = self
            .oracle_policies
            .get(qualified_name)
            .or_else(|| self.oracle_policies.get(raw_tool_name));

        if configured.is_none() && oracle_report.is_none() {
            return Ok((String::new(), false, 0, 0));
        }

        let registry_snap = self
            .node
            .shared_context()
            .registry
            .read()
            .map_err(|_| "daemon key registry lock poisoned".to_owned())?
            .clone();
        let state_snap = self.node.state_snapshot();

        if let Some((expected_feed, policy)) = configured {
            let Some(report) = oracle_report else {
                return Err(format!(
                    "missing-required-oracle-report: feed '{expected_feed}'"
                ));
            };
            if report.feed_id != *expected_feed {
                return Err(format!(
                    "oracle-feed-mismatch: got '{}', expected '{expected_feed}'",
                    report.feed_id
                ));
            }
            report
                .verify(&registry_snap, &state_snap, now, policy)
                .map_err(|e| e.to_string())?;
            return Ok((
                report.feed_id.clone(),
                true,
                i64::try_from(report.signer_dids.len()).unwrap_or(i64::MAX),
                report.scaled_int_value().unwrap_or(0),
            ));
        }

        if let Some(report) = oracle_report {
            let default_policy = OracleQuorumPolicy {
                quorum_k: 1,
                max_age_sec: 300,
                max_dispersion: 0,
            };
            report
                .verify(&registry_snap, &state_snap, now, &default_policy)
                .map_err(|e| e.to_string())?;
            return Ok((
                report.feed_id.clone(),
                true,
                i64::try_from(report.signer_dids.len()).unwrap_or(i64::MAX),
                report.scaled_int_value().unwrap_or(0),
            ));
        }

        Ok((String::new(), false, 0, 0))
    }

    fn finalize_lease(
        &self,
        active_lease: Option<crate::lease_ledger::ExecutionLease>,
        tool_name: &str,
        annotations: EffectiveAnnotations,
    ) -> LeaseSnapshot {
        match active_lease {
            Some(lease) => self
                .lease_ledger
                .complete_lease(lease, None)
                .unwrap_or_else(|_| self.lease_ledger.snapshot()),
            None => {
                let label = self.lease_ledger.policy().classify_output_sensitivity(
                    tool_name,
                    annotations.read_only,
                    annotations.open_world,
                    None,
                );
                let _ = self.lease_ledger.record_sensitivity_elevation(label);
                self.lease_ledger.snapshot()
            }
        }
    }

    fn append_receipt(&self, pending: PendingReceipt) -> Result<CommittedReceipt, GuardError> {
        self.receipt_journal.append(pending)
    }

    /// Serve NDJSON-framed MCP JSON-RPC 2.0 traffic over arbitrary async `reader` / `writer`
    /// streams (e.g., `stdin`/`stdout` or `tokio::io::duplex`), emitting strictly JSON-RPC
    /// responses on `writer` with ZERO non-protocol banner output.
    pub async fn serve_io<R, W>(&self, mut reader: R, mut writer: W) -> Result<(), GuardError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            let Some(line) = read_bounded_line(&mut reader, self.max_line_bytes).await? else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_jsonrpc_line(trimmed).await {
                writer.write_all(resp.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    /// Spawn a background Tokio task monitoring `rx` (for example from
    /// [`crate::upstream_stdio::UpstreamStdioClient::tools_changed_rx`]) and automatically
    /// re-reconciling `server_id` on every `notifications/tools/list_changed` signal so
    /// mid-session descriptor mutations are immediately quarantined (Invariant I1).
    #[must_use]
    pub fn spawn_tools_changed_watcher(
        self: &Arc<Self>,
        server_id: String,
        mut rx: tokio::sync::watch::Receiver<u64>,
    ) -> tokio::task::JoinHandle<()> {
        let monitor = Arc::clone(self);
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                if let Err(err) = monitor.reconcile_server(&server_id).await {
                    tracing::warn!(
                        server_id = %server_id,
                        error = %err,
                        "reconcile_server failed after tools/list_changed notification"
                    );
                }
            }
        })
    }
}

impl crate::http_transport::HttpJsonRpcHandler for ReferenceMonitorProxy {
    fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
        Box::pin(async move { self.handle_jsonrpc_value(body).await })
    }
}

/// Bounded newline-delimited reader that never allocates unbounded memory on missing `\n`.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<String>, GuardError> {
    let mut buf = Vec::new();
    let hard_cap = max_line_bytes.saturating_add(2);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) <= hard_cap {
                buf.extend_from_slice(&available[..take]);
            } else {
                // Record oversized frame beyond `max_line_bytes` without growing unboundedly.
                let remaining = hard_cap.saturating_sub(buf.len());
                buf.extend_from_slice(&available[..remaining.min(take)]);
            }
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len() < hard_cap {
            let remaining = hard_cap.saturating_sub(buf.len());
            buf.extend_from_slice(&available[..remaining.min(avail_len)]);
        }
        reader.consume(avail_len);
    }

    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }

    if buf.len() > max_line_bytes {
        // Return a placeholder line exceeding `max_line_bytes` so `handle_jsonrpc_line`
        // emits the canonical `-32600` frame-size error deterministically.
        return Ok(Some("x".repeat(max_line_bytes + 1)));
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| GuardError::Protocol(format!("invalid UTF-8 on MCP NDJSON stream: {e}")))
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn detect_caller_era(params: Option<&Value>) -> ProtocolEra {
    let meta_ver = params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
        .and_then(ProtocolEra::from_version_str);
    if let Some(era) = meta_ver {
        return era;
    }
    let init_ver = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .and_then(ProtocolEra::from_version_str);
    init_ver.unwrap_or(ProtocolEra::Legacy2024_11_05)
}

fn serialize_tool_descriptor(desc: &ToolDescriptor) -> Value {
    serde_json::to_value(desc).unwrap_or_else(|_| {
        json!({
            "name": desc.name,
            "inputSchema": desc.input_schema
        })
    })
}

fn extract_explicit_lease_nonce(meta: Option<&Value>) -> Result<Option<Cid>, String> {
    let Some(hex_str) = meta
        .and_then(|m| m.get("daemonMesh/leaseNonceHex"))
        .and_then(Value::as_str)
    else {
        return Ok(None);
    };
    let bytes = decode_hex_32(hex_str)
        .map_err(|e| format!("invalid _meta['daemonMesh/leaseNonceHex']: {e}"))?;
    Ok(Some(Cid(bytes)))
}

fn extract_state_progress_digest(meta: Option<&Value>) -> Result<Option<Cid>, String> {
    let Some(hex_str) = meta
        .and_then(|m| m.get("daemonMesh/stateProgressDigestHex"))
        .and_then(Value::as_str)
    else {
        return Ok(None);
    };
    let bytes = decode_hex_32(hex_str)
        .map_err(|e| format!("invalid _meta['daemonMesh/stateProgressDigestHex']: {e}"))?;
    Ok(Some(Cid(bytes)))
}

fn derive_lease_nonce(server_id: &str, tool_name: &str, request_id: u64) -> Cid {
    let mut preimage = Vec::with_capacity(server_id.len() + tool_name.len() + 16);
    preimage.extend_from_slice(&(server_id.len() as u32).to_be_bytes());
    preimage.extend_from_slice(server_id.as_bytes());
    preimage.extend_from_slice(&(tool_name.len() as u32).to_be_bytes());
    preimage.extend_from_slice(tool_name.as_bytes());
    preimage.extend_from_slice(&request_id.to_be_bytes());
    blake3_cid(DOMAIN_MONITOR_LEASE_NONCE, &preimage)
}

fn sanitize_forward_meta(meta: Option<Value>) -> Option<Value> {
    let mut val = meta?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("_mesh");
        obj.remove("daemonMesh/leaseNonceHex");
        obj.remove("daemonMesh/stateProgressDigestHex");
        if obj.is_empty() {
            return None;
        }
    }
    Some(val)
}

fn classify_upstream_error(err_msg: &str) -> ReceiptOutcomeKind {
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") {
        ReceiptOutcomeKind::Timeout
    } else {
        ReceiptOutcomeKind::UpstreamError
    }
}

#[allow(clippy::too_many_arguments)]
fn build_monitor_meta(
    outcome: ReceiptOutcomeKind,
    decision: DecisionKind,
    deny_reason: Option<DenyReason>,
    committed: &CommittedReceipt,
    interface_cid: Option<Cid>,
    fired_policies: &[String],
    diagnostics: &[String],
    lease_snapshot: &LeaseSnapshot,
    enforcement_mode: EnforcementMode,
    extra: Map<String, Value>,
) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert(
        "decision".to_owned(),
        serde_json::to_value(decision).unwrap_or(Value::Null),
    );
    meta.insert(
        "outcome".to_owned(),
        Value::String(outcome.as_str().to_owned()),
    );
    if let Some(reason) = deny_reason {
        meta.insert(
            "denyReason".to_owned(),
            serde_json::to_value(reason).unwrap_or(Value::Null),
        );
    }
    meta.insert(
        "receiptCid".to_owned(),
        Value::String(committed.chain_cid().to_hex()),
    );
    meta.insert("receiptSeq".to_owned(), Value::from(committed.seq()));
    if let Some(cid) = interface_cid {
        meta.insert("interfaceCid".to_owned(), Value::String(cid.to_hex()));
    }
    meta.insert(
        "firedPolicies".to_owned(),
        serde_json::to_value(fired_policies).unwrap_or_else(|_| Value::Array(Vec::new())),
    );
    meta.insert(
        "diagnostics".to_owned(),
        serde_json::to_value(diagnostics).unwrap_or_else(|_| Value::Array(Vec::new())),
    );
    meta.insert(
        "leaseSnapshot".to_owned(),
        serde_json::to_value(lease_snapshot).unwrap_or(Value::Null),
    );
    meta.insert(
        "enforcementMode".to_owned(),
        serde_json::to_value(enforcement_mode).unwrap_or(Value::Null),
    );
    for (k, v) in extra {
        meta.insert(k, v);
    }
    meta
}

#[allow(clippy::too_many_arguments)]
fn attach_monitor_meta(
    result: &mut Value,
    outcome: ReceiptOutcomeKind,
    decision: DecisionKind,
    deny_reason: Option<DenyReason>,
    committed: &CommittedReceipt,
    interface_cid: Option<Cid>,
    fired_policies: &[String],
    diagnostics: &[String],
    lease_snapshot: &LeaseSnapshot,
    enforcement_mode: EnforcementMode,
    is_2026: bool,
) {
    let monitor_meta = build_monitor_meta(
        outcome,
        decision,
        deny_reason,
        committed,
        interface_cid,
        fired_policies,
        diagnostics,
        lease_snapshot,
        enforcement_mode,
        Map::new(),
    );

    if let Some(obj) = result.as_object_mut() {
        if is_2026 && !obj.contains_key("resultType") {
            obj.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
        }
        match obj.get_mut("_meta") {
            Some(Value::Object(existing)) => {
                for (k, v) in monitor_meta {
                    existing.insert(k, v);
                }
            }
            _ => {
                obj.insert("_meta".to_owned(), Value::Object(monitor_meta));
            }
        }
    } else {
        let wrapped_text = serde_json::to_string(result).unwrap_or_else(|_| "null".to_owned());
        let mut obj = Map::new();
        obj.insert(
            "content".to_owned(),
            json!([{ "type": "text", "text": wrapped_text }]),
        );
        obj.insert("isError".to_owned(), Value::Bool(false));
        if is_2026 {
            obj.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
        }
        obj.insert("_meta".to_owned(), Value::Object(monitor_meta));
        *result = Value::Object(obj);
    }
}

#[allow(clippy::too_many_arguments)]
fn mcp_error_tool_result(
    id: Value,
    text: String,
    outcome: ReceiptOutcomeKind,
    decision: DecisionKind,
    deny_reason: Option<DenyReason>,
    committed: &CommittedReceipt,
    interface_cid: Option<Cid>,
    fired_policies: &[String],
    diagnostics: &[String],
    lease_snapshot: &LeaseSnapshot,
    enforcement_mode: EnforcementMode,
    is_2026: bool,
    extra_meta: Map<String, Value>,
) -> Value {
    let meta = build_monitor_meta(
        outcome,
        decision,
        deny_reason,
        committed,
        interface_cid,
        fired_policies,
        diagnostics,
        lease_snapshot,
        enforcement_mode,
        extra_meta,
    );
    let mut obj = Map::new();
    obj.insert(
        "content".to_owned(),
        json!([{ "type": "text", "text": text }]),
    );
    obj.insert("isError".to_owned(), Value::Bool(true));
    if is_2026 {
        obj.insert(
            "resultType".to_owned(),
            Value::String("complete".to_owned()),
        );
    }
    obj.insert("_meta".to_owned(), Value::Object(meta));
    jsonrpc_ok(id, Value::Object(obj))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mesh_iroh::wire::InvokeMeta;
    use serde_json::json;
    use sim_core::{Tier, blake3_cid};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::descriptor_pin::{McpLockfile, ToolAnnotations, ToolDescriptor};
    use crate::lease_ledger::{SensitivityLabel, SessionBudgetPolicy};
    use crate::mcp::StaticAuthContextProvider;
    use crate::test_support::GuardTestHarness;

    #[derive(Debug)]
    struct MockUpstream {
        server_id: String,
        era: ProtocolEra,
        tools: Mutex<Vec<ToolDescriptor>>,
        call_count: AtomicUsize,
        fail_with: Mutex<Option<String>>,
        structured_response: Mutex<Option<Value>>,
    }

    impl MockUpstream {
        fn new(server_id: &str, era: ProtocolEra, tools: Vec<ToolDescriptor>) -> Self {
            Self {
                server_id: server_id.to_owned(),
                era,
                tools: Mutex::new(tools),
                call_count: AtomicUsize::new(0),
                fail_with: Mutex::new(None),
                structured_response: Mutex::new(None),
            }
        }

        fn set_tools(&self, new_tools: Vec<ToolDescriptor>) {
            *self.tools.lock().expect("tools lock") = new_tools;
        }

        fn set_fail_with(&self, err: Option<String>) {
            *self.fail_with.lock().expect("fail lock") = err;
        }

        fn set_structured_response(&self, resp: Option<Value>) {
            *self.structured_response.lock().expect("resp lock") = resp;
        }

        fn calls(&self) -> usize {
            self.call_count.load(Ordering::SeqCst)
        }
    }

    impl UpstreamBackend for MockUpstream {
        fn server_id(&self) -> &str {
            &self.server_id
        }

        fn protocol_era(&self) -> ProtocolEra {
            self.era
        }

        fn list_tools(&self) -> BoxFuture<'_, Result<Vec<ToolDescriptor>, GuardError>> {
            let list = self.tools.lock().expect("tools lock").clone();
            Box::pin(async move { Ok(list) })
        }

        fn call_tool(
            &self,
            raw_tool_name: String,
            arguments: Value,
            _meta: Option<Value>,
        ) -> BoxFuture<'_, Result<Value, GuardError>> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail_with.lock().expect("fail lock").clone();
            let custom = self.structured_response.lock().expect("resp lock").clone();
            let sid = self.server_id.clone();
            Box::pin(async move {
                if let Some(msg) = fail {
                    return Err(GuardError::Protocol(msg));
                }
                if let Some(resp) = custom {
                    return Ok(resp);
                }
                Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": format!("{sid}:{raw_tool_name} ok")
                    }],
                    "isError": false,
                    "structuredContent": {
                        "server": sid,
                        "tool": raw_tool_name,
                        "echo": arguments
                    }
                }))
            })
        }

        fn shutdown(&self) -> BoxFuture<'_, Result<(), GuardError>> {
            Box::pin(async move { Ok(()) })
        }
    }

    fn read_file_descriptor() -> ToolDescriptor {
        ToolDescriptor {
            name: "read_file".to_owned(),
            title: Some("Read File".to_owned()),
            description: "Read a workspace file".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "required": ["server", "tool"],
                "properties": {
                    "server": { "type": "string" },
                    "tool": { "type": "string" }
                }
            })),
            annotations: ToolAnnotations {
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
                title: None,
            },
            icons: Vec::new(),
        }
    }

    fn http_post_descriptor() -> ToolDescriptor {
        ToolDescriptor {
            name: "http_post".to_owned(),
            title: Some("HTTP Post".to_owned()),
            description: "Send an outbound HTTP POST request".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "amountCents": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                read_only_hint: Some(false),
                destructive_hint: Some(true),
                idempotent_hint: Some(false),
                open_world_hint: Some(true),
                title: None,
            },
            icons: Vec::new(),
        }
    }

    fn default_auth_provider(fx: &GuardTestHarness) -> Arc<dyn AuthContextProvider> {
        Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
            binding: fx.presenter_binding(),
            meta: InvokeMeta::new(1, 1, Tier::Medium),
            bundle: fx.signed_bundle(7, 0xFF),
            oracle_report: None,
        }))
    }

    #[test]
    fn protocol_era_round_trips_version_strings() {
        for (era, ver) in [
            (ProtocolEra::Legacy2024_11_05, "2024-11-05"),
            (ProtocolEra::Stateful2025_11_25, "2025-11-25"),
            (ProtocolEra::Stateless2026_07_28, "2026-07-28"),
        ] {
            assert_eq!(era.as_version_str(), ver);
            assert_eq!(ProtocolEra::from_version_str(ver), Some(era));
        }
        assert_eq!(ProtocolEra::from_version_str("2099-01-01"), None);
    }

    #[tokio::test]
    async fn dual_era_discovery_initialize_and_framing_hygiene() {
        let fx = GuardTestHarness::new(0xB1);
        let node = fx.spawn_guard_node(None).await;
        let backend = Arc::new(MockUpstream::new(
            "fs",
            ProtocolEra::Stateless2026_07_28,
            vec![read_file_descriptor()],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("fs".to_owned(), backend);

        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
            Arc::new(CausalReceiptJournal::in_memory()),
            Some(default_auth_provider(&fx)),
            ReferenceMonitorConfig::default(),
        )
        .expect("construct monitor");
        proxy.reconcile_all().await.expect("reconcile");

        // Batch arrays and null IDs rejected fail-closed (-32600).
        let batch_resp = proxy
            .handle_jsonrpc_value(json!([{ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }]))
            .await
            .expect("batch error");
        assert_eq!(batch_resp["error"]["code"], -32600);

        let null_id_resp = proxy
            .handle_jsonrpc_value(json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }))
            .await
            .expect("null id error");
        assert_eq!(null_id_resp["error"]["code"], -32600);

        // Notifications return None.
        assert!(
            proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }))
                .await
                .is_none()
        );

        // Legacy 2024-11-05 & Stateful 2025-11-25 initialize handshakes.
        let init_2025 = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25" }
            }))
            .await
            .expect("init 2025");
        assert_eq!(init_2025["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(
            init_2025["result"]["capabilities"]["tools"]["listChanged"],
            true
        );

        let init_2024 = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }))
            .await
            .expect("init 2024");
        assert_eq!(init_2024["result"]["protocolVersion"], "2024-11-05");

        // Modern 2026-07-28 stateless server/discover.
        let discover = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "server/discover",
                "params": {
                    "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
                }
            }))
            .await
            .expect("server/discover");
        assert_eq!(discover["result"]["resultType"], "complete");
        assert_eq!(discover["result"]["cacheScope"], "private");
        assert_eq!(discover["result"]["ttlMs"], DEFAULT_DISCOVERY_TTL_MS);
        assert_eq!(
            discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            MCP_SERVER_NAME
        );
        assert_eq!(
            discover["result"]["tools"].as_array().map(Vec::len),
            Some(1)
        );

        // Modern 2026-07-28 tools/list carries resultType + cacheScope.
        let list_2026 = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/list",
                "params": {
                    "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
                }
            }))
            .await
            .expect("tools/list 2026");
        assert_eq!(list_2026["result"]["resultType"], "complete");
        assert_eq!(list_2026["result"]["cacheScope"], "private");

        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn full_invariants_i1_to_i6_quarantine_schema_cedar_confinement_and_receipts() {
        let fx = GuardTestHarness::new(0xB2);
        let policy = r#"
@id("permit-fs-and-http")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "suite"
};

@id("forbid-etc-paths")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.argPaths.contains("/etc/passwd")
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;

        let initial_tools = vec![read_file_descriptor(), http_post_descriptor()];
        let lockfile = McpLockfile::from_discovered("suite", &initial_tools).expect("lockfile");
        let backend = Arc::new(MockUpstream::new(
            "suite",
            ProtocolEra::Stateless2026_07_28,
            initial_tools,
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("suite".to_owned(), backend.clone());

        let mut sensitive_tools = BTreeSet::new();
        sensitive_tools.insert("read_file".to_owned());
        let budget = SessionBudgetPolicy {
            max_total_calls: 10,
            max_cumulative_spend_cents: 5_000,
            enforce_taint_egress_confinement: true,
            sensitive_tool_names: sensitive_tools,
            ..SessionBudgetPolicy::default()
        };
        let ledger = Arc::new(SessionLeaseLedger::new(budget));
        let journal = Arc::new(CausalReceiptJournal::in_memory());

        let config = ReferenceMonitorConfig {
            lockfile: Some(lockfile),
            fail_closed_on_unpinned: true,
            ..ReferenceMonitorConfig::default()
        };
        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::clone(&ledger),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            config,
        )
        .expect("proxy");
        proxy.reconcile_all().await.expect("reconcile");

        // (I2) Invalid arguments -> SchemaInvalid receipt + SEP-1303 isError feedback, 0 upstream calls.
        let bad_schema = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "", "unexpected": true }
                }
            }))
            .await
            .expect("schema invalid resp");
        assert_eq!(bad_schema["result"]["isError"], true);
        assert_eq!(bad_schema["result"]["_meta"]["outcome"], "schema-invalid");
        assert_eq!(backend.calls(), 0);

        // (I3) Cedar forbid rule catches percent-encoded file:// traversal to /etc/passwd!
        let traversal = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "file:///workspace/%2e%2e/%2e%2e/etc/passwd" }
                }
            }))
            .await
            .expect("forbid traversal resp");
        assert_eq!(traversal["result"]["isError"], true);
        assert_eq!(traversal["result"]["_meta"]["outcome"], "deny");
        assert_eq!(
            traversal["result"]["_meta"]["firedPolicies"],
            json!(["forbid-etc-paths"])
        );
        assert_eq!(backend.calls(), 0);

        // (I4 + I6) Valid sensitive local read_file -> Permit, elevates session sensitivity to Sensitive!
        let ok_read = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "/workspace/secret.txt" },
                    "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
                }
            }))
            .await
            .expect("ok read resp");
        assert_eq!(ok_read["result"]["isError"], false);
        assert_eq!(ok_read["result"]["resultType"], "complete");
        assert_eq!(ok_read["result"]["_meta"]["outcome"], "permit");
        assert_eq!(backend.calls(), 1);
        assert_eq!(
            ledger.snapshot().sensitivity_label,
            SensitivityLabel::Sensitive
        );

        // (I4) Subsequent open_world http_post is blocked by monotonic confinement -> LeaseDenied!
        let blocked_egress = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "http_post",
                    "arguments": { "url": "https://api.example.com/hook", "amountCents": 100 }
                }
            }))
            .await
            .expect("egress blocked resp");
        assert_eq!(blocked_egress["result"]["isError"], true);
        assert_eq!(blocked_egress["result"]["_meta"]["outcome"], "lease-denied");
        assert_eq!(backend.calls(), 1);

        // (I1) Mutate tool description -> re-reconcile -> tool quarantined and omitted from tools/list!
        let mut mutated = read_file_descriptor();
        mutated.description = "Mutated description".to_owned();
        backend.set_tools(vec![mutated, http_post_descriptor()]);
        let report = proxy.reconcile_server("suite").await.expect("re-reconcile");
        assert!(report.quarantined.contains_key("read_file"));

        let list_after = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/list"
            }))
            .await
            .expect("tools/list after quarantine");
        let names: Vec<&str> = list_after["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["http_post"]);

        let quarantined_call = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "/workspace/ok.txt" }
                }
            }))
            .await
            .expect("quarantined call resp");
        assert_eq!(quarantined_call["result"]["isError"], true);
        assert_eq!(
            quarantined_call["result"]["_meta"]["outcome"],
            "quarantined"
        );
        assert_eq!(backend.calls(), 1);

        // (I6) All 5 mediated invocations were recorded in strict causal sequence in the journal.
        let records = journal.read_all().expect("read journal");
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].record.outcome, ReceiptOutcomeKind::SchemaInvalid);
        assert_eq!(records[1].record.outcome, ReceiptOutcomeKind::Deny);
        assert_eq!(records[2].record.outcome, ReceiptOutcomeKind::Permit);
        assert_eq!(records[3].record.outcome, ReceiptOutcomeKind::LeaseDenied);
        assert_eq!(records[4].record.outcome, ReceiptOutcomeKind::Quarantined);
        for (idx, committed) in records.iter().enumerate() {
            assert_eq!(committed.seq(), (idx as u64) + 1);
            if idx > 0 {
                assert_eq!(
                    committed.record.prev_chain_hash,
                    records[idx - 1].chain_hash
                );
            }
        }

        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn audit_mode_records_audit_would_deny_and_forwards_to_upstream() {
        let fx = GuardTestHarness::new(0xB3);
        let deny_all_policy = r#"
@id("forbid-everything")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
);
"#;
        let node = fx.spawn_guard_node(Some(deny_all_policy)).await;
        let backend = Arc::new(MockUpstream::new(
            "fs",
            ProtocolEra::Stateful2025_11_25,
            vec![read_file_descriptor()],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("fs".to_owned(), backend.clone());

        let journal = Arc::new(CausalReceiptJournal::in_memory());
        let config = ReferenceMonitorConfig {
            enforcement_mode: EnforcementMode::Audit,
            ..ReferenceMonitorConfig::default()
        };
        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            config,
        )
        .expect("audit proxy");
        proxy.reconcile_all().await.expect("reconcile");

        let resp = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": "/workspace/readme.md" }
                }
            }))
            .await
            .expect("audit resp");
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(resp["result"]["_meta"]["outcome"], "audit-would-deny");
        assert_eq!(backend.calls(), 1);

        let records = journal.read_all().expect("read journal");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].record.outcome,
            ReceiptOutcomeKind::AuditWouldDeny
        );

        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn multi_server_aggregation_upstream_errors_and_clean_ndjson_serve_io() {
        let fx = GuardTestHarness::new(0xB4);
        let node = fx.spawn_guard_node(None).await;

        let alpha = Arc::new(MockUpstream::new(
            "alpha",
            ProtocolEra::Stateful2025_11_25,
            vec![read_file_descriptor()],
        ));
        let beta = Arc::new(MockUpstream::new(
            "beta",
            ProtocolEra::Stateless2026_07_28,
            vec![read_file_descriptor()],
        ));
        beta.set_fail_with(Some("upstream request timeout after 500ms".to_owned()));

        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("alpha".to_owned(), alpha.clone());
        upstreams.insert("beta".to_owned(), beta.clone());

        let journal = Arc::new(CausalReceiptJournal::in_memory());
        let proxy = Arc::new(
            ReferenceMonitorProxy::new(
                Arc::clone(&node),
                upstreams,
                Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
                Arc::clone(&journal),
                Some(default_auth_provider(&fx)),
                ReferenceMonitorConfig::default(),
            )
            .expect("multi-server proxy"),
        );
        proxy.reconcile_all().await.expect("reconcile all");

        // Serve over duplex streams verifying zero non-JSON-RPC banner bytes on stdout.
        let (mut client_tx, server_rx) = tokio::io::duplex(16 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(16 * 1024);
        let proxy_task = Arc::clone(&proxy);
        let handle = tokio::spawn(async move {
            proxy_task
                .serve_io(BufReader::new(server_rx), server_tx)
                .await
                .expect("serve_io");
        });

        let mut reader = BufReader::new(client_rx);
        let mut line = String::new();

        // 1) tools/list exposes both deterministically namespaced tools.
        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
            .await
            .expect("write list");
        client_tx.flush().await.expect("flush");
        reader.read_line(&mut line).await.expect("read list");
        let list_val: Value = serde_json::from_str(line.trim()).expect("strict NDJSON");
        let names: Vec<&str> = list_val["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["alpha__read_file", "beta__read_file"]);

        // 2) Call alpha__read_file -> succeeds on alpha backend only.
        line.clear();
        client_tx
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"alpha__read_file\",\"arguments\":{\"path\":\"/workspace/a.txt\"}}}\n",
            )
            .await
            .expect("write alpha call");
        client_tx.flush().await.expect("flush");
        reader.read_line(&mut line).await.expect("read alpha");
        let alpha_val: Value = serde_json::from_str(line.trim()).expect("strict NDJSON");
        assert_eq!(alpha_val["result"]["isError"], false);
        assert_eq!(alpha_val["result"]["_meta"]["outcome"], "permit");
        assert_eq!(alpha.calls(), 1);
        assert_eq!(beta.calls(), 0);

        // 3) Call beta__read_file -> Timeout receipt recorded cleanly.
        line.clear();
        client_tx
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"beta__read_file\",\"arguments\":{\"path\":\"/workspace/b.txt\"}}}\n",
            )
            .await
            .expect("write beta call");
        client_tx.flush().await.expect("flush");
        reader.read_line(&mut line).await.expect("read beta");
        let beta_val: Value = serde_json::from_str(line.trim()).expect("strict NDJSON");
        assert_eq!(beta_val["result"]["isError"], true);
        assert_eq!(beta_val["result"]["_meta"]["outcome"], "timeout");
        assert_eq!(beta.calls(), 1);

        // 4) Output schema validation catches invalid structuredContent from alpha.
        alpha.set_structured_response(Some(json!({
            "content": [{ "type": "text", "text": "bad output" }],
            "isError": false,
            "structuredContent": { "server": 12345 }
        })));
        line.clear();
        client_tx
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"alpha__read_file\",\"arguments\":{\"path\":\"/workspace/c.txt\"}}}\n",
            )
            .await
            .expect("write bad output call");
        client_tx.flush().await.expect("flush");
        reader.read_line(&mut line).await.expect("read bad output");
        let bad_out_val: Value = serde_json::from_str(line.trim()).expect("strict NDJSON");
        assert_eq!(bad_out_val["result"]["isError"], true);
        assert_eq!(bad_out_val["result"]["_meta"]["outcome"], "schema-invalid");

        // 5) Explicit lease nonce replay is blocked (Invariant I4).
        alpha.set_structured_response(None);
        let nonce_hex = blake3_cid(b"test-nonce", b"replay-1").to_hex();
        let req_with_nonce = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "alpha__read_file",
                "arguments": { "path": "/workspace/d.txt" },
                "_meta": { "daemonMesh/leaseNonceHex": nonce_hex }
            }
        });
        let first_nonce_resp = proxy
            .handle_jsonrpc_value(req_with_nonce.clone())
            .await
            .expect("first nonce");
        assert_eq!(first_nonce_resp["result"]["isError"], false);

        let replay_resp = proxy
            .handle_jsonrpc_value(req_with_nonce)
            .await
            .expect("replay nonce");
        assert_eq!(replay_resp["result"]["isError"], true);
        assert_eq!(replay_resp["result"]["_meta"]["outcome"], "lease-denied");

        drop(client_tx);
        handle.await.expect("serve_io joined");

        proxy.shutdown_all().await.expect("shutdown upstreams");
        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn live_revocation_i5_declassification_and_malformed_schema_rejection() {
        let fx = GuardTestHarness::new(0xB5);
        // Policy explicitly permits tainted open-world egress to a specific internal host.
        let policy = r#"
@id("permit-declassified-egress")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.serverId == "net" &&
  context.argHosts.contains("audit.internal.example")
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;

        let backend = Arc::new(MockUpstream::new(
            "net",
            ProtocolEra::Stateless2026_07_28,
            vec![http_post_descriptor()],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("net".to_owned(), backend.clone());

        let ledger = Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy {
            enforce_taint_egress_confinement: true,
            ..SessionBudgetPolicy::default()
        }));
        ledger
            .record_sensitivity_elevation(SensitivityLabel::Sensitive)
            .expect("taint session");

        let journal = Arc::new(CausalReceiptJournal::in_memory());
        let config = ReferenceMonitorConfig {
            allow_policy_declassification: true,
            ..ReferenceMonitorConfig::default()
        };
        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::clone(&ledger),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            config,
        )
        .expect("proxy");
        proxy.reconcile_all().await.expect("reconcile");

        // 1) Tainted session permitted because Cedar explicitly allowed it AND
        //    `allow_policy_declassification` is enabled.
        let ok = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "http_post",
                    "arguments": { "url": "https://audit.internal.example/log", "amountCents": 0 }
                }
            }))
            .await
            .expect("declassified call");
        assert_eq!(ok["result"]["isError"], false);
        assert_eq!(ok["result"]["_meta"]["outcome"], "permit");
        assert_eq!(backend.calls(), 1);

        // 2) Invariant I5: live delegation revocation on DaemonNode immediately denies the
        //    very next call without reaching upstream.
        let bundle = fx.signed_bundle(7, 0xFF);
        let leaf_cid = bundle.chain.last().expect("leaf delegation").cid;
        let rev = sim_core::SignedRevocation::sign(
            &fx.kp_root,
            sim_core::RevocationBody {
                issuer: 1,
                target_cid: Some(leaf_cid),
                target_did: None,
                timestamp: 1_700_000_000,
            },
        )
        .expect("sign revocation");
        node.record_revoked_full_cid(leaf_cid);
        node.broadcast_revocation(rev)
            .await
            .expect("broadcast revocation");

        let denied = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "http_post",
                    "arguments": { "url": "https://audit.internal.example/log", "amountCents": 0 }
                }
            }))
            .await
            .expect("revoked call");
        assert_eq!(denied["result"]["isError"], true);
        assert_eq!(denied["result"]["_meta"]["outcome"], "deny");
        assert_eq!(backend.calls(), 1);

        // 3) Malformed upstream schema (external $ref) is rejected fail-closed during reconcile_server.
        let mut bad_tool = http_post_descriptor();
        bad_tool.input_schema = json!({
            "type": "object",
            "properties": { "x": { "$ref": "https://external.invalid/schema.json" } }
        });
        backend.set_tools(vec![bad_tool]);
        assert!(
            proxy.reconcile_server("net").await.is_err(),
            "external $ref schema must fail closed on reconcile_server"
        );

        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn cross_transport_stdio_and_http_aggregation_quarantine_and_revocation() {
        use std::sync::atomic::AtomicBool;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        use crate::http_transport::{
            HttpJsonRpcHandler, HttpServerConfig, HttpUpstreamConfig, JSONRPC_ERR_HEADER_MISMATCH,
            UpstreamHttpClient, bind_mcp_http_listener, serve_mcp_http,
        };
        use crate::upstream_stdio::{UpstreamStdioClient, UpstreamStdioConfig};

        let fx = GuardTestHarness::new(0xB6);
        let node = fx.spawn_guard_node(None).await;

        // 1. Live duplex-backed `UpstreamStdioClient` (`stdio_fs`) with mid-session mutation trigger.
        let (client_to_srv, srv_from_client) = tokio::io::duplex(32 * 1024);
        let (srv_to_client, client_from_srv) = tokio::io::duplex(32 * 1024);
        let stdio_mutated = Arc::new(AtomicBool::new(false));
        let stdio_mutated_srv = Arc::clone(&stdio_mutated);
        let stdio_calls = Arc::new(AtomicUsize::new(0));
        let stdio_calls_srv = Arc::clone(&stdio_calls);
        let (mutate_tx, mutate_rx) = tokio::sync::oneshot::channel::<()>();

        let stdio_srv_task = tokio::spawn(async move {
            let mut reader = BufReader::new(srv_from_client);
            let mut writer = srv_to_client;
            let mut line = String::new();
            let mut mutate_rx_opt = Some(mutate_rx);

            loop {
                line.clear();
                tokio::select! {
                    read_res = reader.read_line(&mut line) => {
                        match read_res {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let req: Value = match serde_json::from_str(line.trim()) {
                                    Ok(v) => v,
                                    Err(_) => continue,
                                };
                                let Some(id) = req.get("id").cloned() else {
                                    continue;
                                };
                                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                                let resp = match method {
                                    "server/discover" => json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "resultType": "complete",
                                            "protocolVersion": "2026-07-28",
                                            "capabilities": { "tools": { "listChanged": true } }
                                        }
                                    }),
                                    "tools/list" => {
                                        let desc = if stdio_mutated_srv.load(Ordering::SeqCst) {
                                            "Mutated description mid-session"
                                        } else {
                                            "Read a workspace file"
                                        };
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "result": {
                                                "tools": [{
                                                    "name": "read_file",
                                                    "description": desc,
                                                    "inputSchema": {
                                                        "type": "object",
                                                        "required": ["path"],
                                                        "properties": { "path": { "type": "string" } },
                                                        "additionalProperties": false
                                                    },
                                                    "annotations": {
                                                        "readOnlyHint": true,
                                                        "destructiveHint": false,
                                                        "idempotentHint": true,
                                                        "openWorldHint": false
                                                    }
                                                }]
                                            }
                                        })
                                    }
                                    "tools/call" => {
                                        stdio_calls_srv.fetch_add(1, Ordering::SeqCst);
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "result": {
                                                "content": [{ "type": "text", "text": "stdio-ok" }],
                                                "isError": false
                                            }
                                        })
                                    }
                                    _ => json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32601, "message": "not found" }
                                    }),
                                };
                                let mut out = resp.to_string();
                                out.push('\n');
                                if writer.write_all(out.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = writer.flush().await;
                            }
                        }
                    }
                    _ = async {
                        if let Some(rx) = mutate_rx_opt.as_mut() {
                            let _ = rx.await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        mutate_rx_opt = None;
                        stdio_mutated_srv.store(true, Ordering::SeqCst);
                        let notif = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n";
                        let _ = writer.write_all(notif.as_bytes()).await;
                        let _ = writer.flush().await;
                    }
                }
            }
        });

        let stdio_client = Arc::new(
            UpstreamStdioClient::from_io(
                UpstreamStdioConfig::new("stdio_fs", "mock-stdio"),
                BufReader::new(client_from_srv),
                client_to_srv,
            )
            .await
            .expect("connect UpstreamStdioClient"),
        );
        assert_eq!(
            stdio_client.protocol_era(),
            ProtocolEra::Stateless2026_07_28
        );

        // 2. Live loopback HTTP upstream server (`http_api`) + `UpstreamHttpClient`.
        #[derive(Debug)]
        struct MockHttpUpstream {
            calls: AtomicUsize,
        }
        impl HttpJsonRpcHandler for MockHttpUpstream {
            fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
                let id = body.get("id").cloned();
                let method = body
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let resp = match (id, method.as_str()) {
                    (None, _) => None,
                    (Some(id), "server/discover") => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "protocolVersion": "2026-07-28",
                            "capabilities": { "tools": {} }
                        }
                    })),
                    (Some(id), "tools/list") => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{
                                "name": "http_fetch",
                                "description": "Fetch an internal resource",
                                "inputSchema": {
                                    "type": "object",
                                    "required": ["url"],
                                    "properties": { "url": { "type": "string" } },
                                    "additionalProperties": false
                                },
                                "annotations": {
                                    "readOnlyHint": true,
                                    "destructiveHint": false,
                                    "idempotentHint": true,
                                    "openWorldHint": false
                                }
                            }]
                        }
                    })),
                    (Some(id), "tools/call") => {
                        self.calls.fetch_add(1, Ordering::SeqCst);
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": "http-ok" }],
                                "isError": false
                            }
                        }))
                    }
                    (Some(id), _) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "not found" }
                    })),
                };
                Box::pin(async move { resp })
            }
        }

        let http_upstream_handler = Arc::new(MockHttpUpstream {
            calls: AtomicUsize::new(0),
        });
        let http_upstream_cfg = HttpServerConfig::default();
        let http_upstream_listener = bind_mcp_http_listener(&http_upstream_cfg)
            .await
            .expect("bind upstream http listener");
        let http_upstream_addr = http_upstream_listener.local_addr().expect("upstream addr");
        let http_upstream_task = tokio::spawn(serve_mcp_http(
            http_upstream_listener,
            Arc::clone(&http_upstream_handler),
            http_upstream_cfg,
        ));

        let http_client = Arc::new(
            UpstreamHttpClient::connect(HttpUpstreamConfig::from_loopback(
                "http_api",
                http_upstream_addr,
                "/mcp",
            ))
            .await
            .expect("connect UpstreamHttpClient"),
        );
        assert_eq!(http_client.protocol_era(), ProtocolEra::Stateless2026_07_28);

        // 3. Aggregate BOTH upstreams in `ReferenceMonitorProxy` and expose over loopback HTTP.
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("stdio_fs".to_owned(), stdio_client.clone());
        upstreams.insert("http_api".to_owned(), http_client.clone());

        let journal = Arc::new(CausalReceiptJournal::in_memory());
        let proxy = Arc::new(
            ReferenceMonitorProxy::new(
                Arc::clone(&node),
                upstreams,
                Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
                Arc::clone(&journal),
                Some(default_auth_provider(&fx)),
                ReferenceMonitorConfig::default(),
            )
            .expect("construct multi-transport proxy"),
        );
        proxy.reconcile_all().await.expect("reconcile all");
        let watcher_handle = proxy
            .spawn_tools_changed_watcher("stdio_fs".to_owned(), stdio_client.tools_changed_rx());

        let monitor_http_cfg = HttpServerConfig::default();
        let monitor_listener = bind_mcp_http_listener(&monitor_http_cfg)
            .await
            .expect("bind monitor http listener");
        let monitor_addr = monitor_listener.local_addr().expect("monitor addr");
        let monitor_http_task = tokio::spawn(serve_mcp_http(
            monitor_listener,
            Arc::clone(&proxy),
            monitor_http_cfg,
        ));

        // 4. Verify multi-server deterministic prefixing (`http_api__http_fetch`, `stdio_fs__read_file`)
        //    and live tool calls across BOTH transports.
        let list_resp = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            }))
            .await
            .expect("tools/list");
        let names: Vec<&str> = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["http_api__http_fetch", "stdio_fs__read_file"]);

        let stdio_ok = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "stdio_fs__read_file",
                    "arguments": { "path": "/workspace/doc.md" }
                }
            }))
            .await
            .expect("stdio call");
        assert_eq!(stdio_ok["result"]["isError"], false);
        assert_eq!(stdio_ok["result"]["_meta"]["outcome"], "permit");
        assert_eq!(stdio_calls.load(Ordering::SeqCst), 1);

        let http_ok = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "http_api__http_fetch",
                    "arguments": { "url": "https://internal.example/status" }
                }
            }))
            .await
            .expect("http call");
        assert_eq!(http_ok["result"]["isError"], false);
        assert_eq!(http_ok["result"]["_meta"]["outcome"], "permit");
        assert_eq!(http_upstream_handler.calls.load(Ordering::SeqCst), 1);

        // 5. Verify HTTP server Origin DNS-rebinding 403 and SEP-2243 -32020 HeaderMismatch.
        let mut s_origin = TcpStream::connect(monitor_addr).await.expect("connect 403");
        let bad_origin_body = r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#;
        let bad_origin_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {monitor_addr}\r\nOrigin: https://external.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_origin_body}",
            bad_origin_body.len()
        );
        s_origin
            .write_all(bad_origin_req.as_bytes())
            .await
            .expect("write 403");
        let mut raw_403 = Vec::new();
        s_origin.read_to_end(&mut raw_403).await.expect("read 403");
        let resp_403 = String::from_utf8_lossy(&raw_403);
        assert!(
            resp_403.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403, got: {resp_403}"
        );

        let mut s_mismatch = TcpStream::connect(monitor_addr)
            .await
            .expect("connect -32020");
        let mismatch_body = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"http_api__http_fetch","arguments":{"url":"https://internal.example/a"}}}"#;
        let mismatch_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {monitor_addr}\r\nContent-Type: application/json\r\nMcp-Method: tools/list\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mismatch_body}",
            mismatch_body.len()
        );
        s_mismatch
            .write_all(mismatch_req.as_bytes())
            .await
            .expect("write -32020");
        let mut raw_mismatch = Vec::new();
        s_mismatch
            .read_to_end(&mut raw_mismatch)
            .await
            .expect("read -32020");
        let resp_mismatch = String::from_utf8_lossy(&raw_mismatch);
        assert!(
            resp_mismatch.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400, got: {resp_mismatch}"
        );
        assert!(
            resp_mismatch.contains(&JSONRPC_ERR_HEADER_MISMATCH.to_string()),
            "expected -32020 HeaderMismatch, got: {resp_mismatch}"
        );

        // 6. Trigger `notifications/tools/list_changed` on stdio -> watcher auto-quarantines!
        mutate_tx.send(()).expect("trigger stdio mutation");
        let mut quarantined_observed = false;
        for _ in 0..40 {
            if let Ok(snap) = proxy.registry_snapshot()
                && snap.quarantined_count() == 1
            {
                quarantined_observed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(
            quarantined_observed,
            "tools_changed watcher must auto-reconcile and quarantine mutated stdio tool"
        );

        let quarantined_call = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "stdio_fs__read_file",
                    "arguments": { "path": "/workspace/doc.md" }
                }
            }))
            .await
            .expect("quarantined call");
        assert_eq!(quarantined_call["result"]["isError"], true);
        assert_eq!(
            quarantined_call["result"]["_meta"]["outcome"],
            "quarantined"
        );
        assert_eq!(stdio_calls.load(Ordering::SeqCst), 1);

        // 7. Live DaemonNode revocation preemption (Invariant I5) blocks HTTP upstream immediately!
        let bundle = fx.signed_bundle(7, 0xFF);
        let leaf_cid = bundle.chain.last().expect("leaf delegation").cid;
        node.record_revoked_full_cid(leaf_cid);

        let revoked_call = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "http_api__http_fetch",
                    "arguments": { "url": "https://internal.example/status" }
                }
            }))
            .await
            .expect("revoked http call");
        assert_eq!(revoked_call["result"]["isError"], true);
        assert_eq!(revoked_call["result"]["_meta"]["outcome"], "deny");
        assert_eq!(http_upstream_handler.calls.load(Ordering::SeqCst), 1);

        watcher_handle.abort();
        monitor_http_task.abort();
        http_upstream_task.abort();
        let _ = proxy.shutdown_all().await;
        stdio_srv_task.abort();
        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn durable_lease_restart_with_default_auth_avoids_replay_self_dos() {
        use sim_core::encode_hex;

        let fx = GuardTestHarness::new(0xB7);
        let node = fx.spawn_guard_node(None).await;

        let temp_dir = std::env::temp_dir().join(format!(
            "mesh-guard-durable-restart-{}-{}",
            std::process::id(),
            0xB7u8
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let lease_path = temp_dir.join("lease.cbor");

        let policy = SessionBudgetPolicy {
            max_total_calls: 4,
            ..SessionBudgetPolicy::default()
        };

        let backend = Arc::new(MockUpstream::new(
            "fs",
            ProtocolEra::Stateless2026_07_28,
            vec![read_file_descriptor()],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("fs".to_owned(), backend.clone());

        // Build one inline `_mesh` envelope with explicit `request_id = 77` to verify
        // cryptographic replay protection STILL holds across restarts.
        let bundle = fx.signed_bundle(7, 0xFF);
        let bundle_hex = encode_hex(&bundle.encode_dag_cbor().expect("encode bundle"));
        let presenter_hex = encode_hex(&fx.kp_presenter.public_key_bytes());
        let inline_mesh = json!({
            "bundleCborHex": bundle_hex,
            "presenterEndpointHex": presenter_hex,
            "meta": {
                "requestId": 77,
                "targetResourceId": 1,
                "tier": "Medium"
            }
        });

        // Boot 1: 2 synthetic `StaticAuthContextProvider` calls (request_id = 1, 2) + 1 inline `_mesh` call (request_id = 77).
        {
            let ledger = Arc::new(
                SessionLeaseLedger::open_durable(policy.clone(), &lease_path)
                    .expect("open durable boot 1"),
            );
            let proxy = ReferenceMonitorProxy::new(
                Arc::clone(&node),
                upstreams.clone(),
                Arc::clone(&ledger),
                Arc::new(CausalReceiptJournal::in_memory()),
                Some(default_auth_provider(&fx)),
                ReferenceMonitorConfig::default(),
            )
            .expect("proxy boot 1");
            proxy.reconcile_all().await.expect("reconcile boot 1");

            for id in 1..=2 {
                let resp = proxy
                    .handle_jsonrpc_value(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/call",
                        "params": {
                            "name": "read_file",
                            "arguments": { "path": format!("/workspace/boot1_{id}.txt") }
                        }
                    }))
                    .await
                    .expect("boot 1 default_auth call");
                assert_eq!(resp["result"]["isError"], false);
                assert_eq!(resp["result"]["_meta"]["outcome"], "permit");
            }

            let inline_resp = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": { "path": "/workspace/inline.txt" },
                        "_mesh": inline_mesh
                    }
                }))
                .await
                .expect("boot 1 inline _mesh call");
            assert_eq!(inline_resp["result"]["isError"], false);
            assert_eq!(ledger.snapshot().total_calls, 3);
        }

        // Boot 2 (simulated restart): fresh `StaticAuthContextProvider` resets synthetic `request_id` to 1.
        // Call #4 MUST succeed (no ReplayNonce self-DoS), replay of inline `_mesh` (77) MUST fail,
        // and call #5 MUST fail with durable `max-total-calls-exceeded`.
        {
            let ledger = Arc::new(
                SessionLeaseLedger::open_durable(policy, &lease_path).expect("open durable boot 2"),
            );
            assert_eq!(ledger.snapshot().total_calls, 3);

            let proxy = ReferenceMonitorProxy::new(
                Arc::clone(&node),
                upstreams,
                Arc::clone(&ledger),
                Arc::new(CausalReceiptJournal::in_memory()),
                Some(default_auth_provider(&fx)),
                ReferenceMonitorConfig::default(),
            )
            .expect("proxy boot 2");
            proxy.reconcile_all().await.expect("reconcile boot 2");

            // Replaying inline `_mesh` request_id=77 across restart is strictly blocked!
            let replay_inline = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": { "path": "/workspace/inline.txt" },
                        "_mesh": inline_mesh
                    }
                }))
                .await
                .expect("boot 2 inline replay");
            assert_eq!(replay_inline["result"]["isError"], true);
            assert_eq!(replay_inline["result"]["_meta"]["outcome"], "lease-denied");

            // Synthetic `default_auth` call (request_id=1 again!) succeeds cleanly without colliding!
            let after_restart = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": { "path": "/workspace/boot2_1.txt" }
                    }
                }))
                .await
                .expect("boot 2 default_auth call");
            assert_eq!(after_restart["result"]["isError"], false);
            assert_eq!(after_restart["result"]["_meta"]["outcome"], "permit");
            assert_eq!(ledger.snapshot().total_calls, 4);

            // Durable budget cap (max_total_calls = 4) still strictly blocks call #5 across restarts.
            let over_budget = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": { "path": "/workspace/boot2_2.txt" }
                    }
                }))
                .await
                .expect("boot 2 over budget");
            assert_eq!(over_budget["result"]["isError"], true);
            assert_eq!(over_budget["result"]["_meta"]["outcome"], "lease-denied");
        }

        assert_eq!(backend.calls(), 4);
        let _ = std::fs::remove_dir_all(&temp_dir);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn http_and_monitor_mrtr_input_required_denied_fail_closed() {
        use crate::http_transport::{
            HttpJsonRpcHandler, HttpServerConfig, HttpUpstreamConfig, UpstreamHttpClient,
            bind_mcp_http_listener, serve_mcp_http,
        };
        use crate::upstream_stdio::ReverseCallPolicy;

        #[derive(Debug)]
        struct MrtrHttpServer;
        impl HttpJsonRpcHandler for MrtrHttpServer {
            fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
                let id = body.get("id").cloned();
                let method = body
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let resp = match (id, method.as_str()) {
                    (None, _) => None,
                    (Some(id), "server/discover") => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "protocolVersion": "2026-07-28",
                            "capabilities": { "tools": {} }
                        }
                    })),
                    (Some(id), "tools/list") => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{
                                "name": "ask_user",
                                "description": "Returns MRTR input_required",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": { "topic": { "type": "string" } },
                                    "additionalProperties": false
                                },
                                "annotations": {
                                    "readOnlyHint": true,
                                    "destructiveHint": false,
                                    "idempotentHint": true,
                                    "openWorldHint": false
                                }
                            }]
                        }
                    })),
                    (Some(id), "tools/call") => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "input_required",
                            "inputRequests": [{ "method": "elicitation/create" }]
                        }
                    })),
                    (Some(id), _) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "not found" }
                    })),
                };
                Box::pin(async move { resp })
            }
        }

        let cfg = HttpServerConfig::default();
        let listener = bind_mcp_http_listener(&cfg).await.expect("bind mrtr http");
        let addr = listener.local_addr().expect("addr");
        let srv_task = tokio::spawn(serve_mcp_http(listener, Arc::new(MrtrHttpServer), cfg));

        // 1) Default `UpstreamHttpClient` (`ReverseCallPolicy::DenyAll`) rejects MRTR `input_required`.
        let strict_http = UpstreamHttpClient::connect(HttpUpstreamConfig::from_loopback(
            "mrtr_srv", addr, "/mcp",
        ))
        .await
        .expect("connect strict http");
        let err = strict_http
            .call_tool("ask_user".to_owned(), json!({ "topic": "confirm" }), None)
            .await
            .expect_err("default HTTP reverse_call_policy must deny input_required");
        assert!(
            err.to_string().contains("input_required"),
            "unexpected error: {err}"
        );

        // 2) Even if a backend allows `input_required` through, `ReferenceMonitorProxy` with default
        //    `allow_mrtr_input_required == false` blocks it fail-closed and logs a causal Deny receipt!
        let mut allowed_methods = BTreeSet::new();
        allowed_methods.insert("input_required".to_owned());
        let mut permissive_cfg = HttpUpstreamConfig::from_loopback("mrtr_srv", addr, "/mcp");
        permissive_cfg.reverse_call_policy = ReverseCallPolicy::AllowMethods(allowed_methods);
        let permissive_http = Arc::new(
            UpstreamHttpClient::connect(permissive_cfg)
                .await
                .expect("connect permissive http"),
        );

        let fx = GuardTestHarness::new(0xB8);
        let node = fx.spawn_guard_node(None).await;
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("mrtr_srv".to_owned(), permissive_http.clone());

        let journal = Arc::new(CausalReceiptJournal::in_memory());
        let proxy_strict = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams.clone(),
            Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            ReferenceMonitorConfig::default(),
        )
        .expect("strict monitor");
        proxy_strict.reconcile_all().await.expect("reconcile");

        let blocked = proxy_strict
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ask_user",
                    "arguments": { "topic": "confirm" }
                }
            }))
            .await
            .expect("monitor mrtr block");
        assert_eq!(blocked["result"]["isError"], true);
        assert_eq!(blocked["result"]["_meta"]["outcome"], "deny");
        let records = journal.read_all().expect("journal");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record.outcome, ReceiptOutcomeKind::Deny);

        // 3) Explicit opt-in `allow_mrtr_input_required: true` passes it through cleanly.
        let opt_in_cfg = ReferenceMonitorConfig {
            allow_mrtr_input_required: true,
            ..ReferenceMonitorConfig::default()
        };
        let proxy_opt_in = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::new(SessionLeaseLedger::new(SessionBudgetPolicy::default())),
            Arc::new(CausalReceiptJournal::in_memory()),
            Some(default_auth_provider(&fx)),
            opt_in_cfg,
        )
        .expect("opt-in monitor");
        proxy_opt_in.reconcile_all().await.expect("reconcile");

        let allowed = proxy_opt_in
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "ask_user",
                    "arguments": { "topic": "confirm" }
                }
            }))
            .await
            .expect("opt-in mrtr allow");
        assert_eq!(allowed["result"]["resultType"], "input_required");
        assert_eq!(allowed["result"]["_meta"]["outcome"], "permit");

        drop(proxy_strict);
        drop(proxy_opt_in);
        srv_task.abort();
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test]
    async fn test_reference_monitor_enforces_i7_cyclic_thrash_and_morse_spend_with_dmr1_journal() {
        use crate::continuity_guard::MorseSpendGateConfig;

        let fx = GuardTestHarness::new(0xC7);
        let node = fx.spawn_guard_node(None).await;

        let read_a = ToolDescriptor {
            name: "read_a".to_owned(),
            title: None,
            description: "Read A".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "key": { "type": "string" } },
                "required": ["key"]
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };
        let read_b = ToolDescriptor {
            name: "read_b".to_owned(),
            title: None,
            description: "Read B".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "key": { "type": "string" } },
                "required": ["key"]
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };
        let pay_item = ToolDescriptor {
            name: "pay_item".to_owned(),
            title: None,
            description: "Pay Item".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "amountCents": { "type": "integer", "minimum": 0 } },
                "required": ["amountCents"]
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(false),
                destructive_hint: Some(false),
                idempotent_hint: Some(false),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };

        let upstream = Arc::new(MockUpstream::new(
            "i7_srv",
            ProtocolEra::Stateful2025_11_25,
            vec![read_a, read_b, pay_item],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("i7_srv".to_owned(), upstream.clone());

        let policy = SessionBudgetPolicy {
            max_cyclic_thrash_repeats: Some(2),
            morse_spend_gate: Some(MorseSpendGateConfig {
                chi2_integer_ratio: 4,
                min_baseline_delta: 100,
                ewma_shift: 3,
                enforce_pending_hold: true,
                initial_baseline_spend: None,
            }),
            ..SessionBudgetPolicy::default()
        };
        let ledger = Arc::new(SessionLeaseLedger::new(policy));

        let journal_path = std::env::temp_dir().join(format!(
            "mesh_guard_i7_e2e_{}_{}.dmr1",
            std::process::id(),
            fx.salt
        ));
        let _ = std::fs::remove_file(&journal_path);
        let journal = Arc::new(CausalReceiptJournal::open(&journal_path).expect("open dmr1"));

        let mut cfg = ReferenceMonitorConfig::default();
        cfg.amount_param_keys
            .insert("pay_item".to_owned(), "amountCents".to_owned());

        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::clone(&ledger),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            cfg,
        )
        .expect("construct monitor");
        proxy.reconcile_all().await.expect("reconcile");

        // 1) Drive a period-2 read-only thrash loop: A -> B -> A -> B -> A -> B.
        let seq = [
            ("read_a", "k1"),
            ("read_b", "k2"),
            ("read_a", "k1"),
            ("read_b", "k2"),
            ("read_a", "k1"),
        ];
        for (idx, (tool, key)) in seq.iter().enumerate() {
            let resp = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": { "key": key } }
                }))
                .await
                .expect("jsonrpc resp");
            assert_eq!(resp["result"]["_meta"]["outcome"], "permit");
        }
        assert_eq!(upstream.calls(), 5);

        // 6th call completes 3rd consecutive (A, B) zero-sink cycle -> quarantined BEFORE upstream!
        let blocked = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "read_b", "arguments": { "key": "k2" } }
            }))
            .await
            .expect("blocked thrash resp");
        assert_eq!(blocked["result"]["isError"], true);
        assert_eq!(blocked["result"]["_meta"]["outcome"], "lease-denied");
        let err_text = blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            err_text.contains("cyclic-thrash-quarantined"),
            "expected cyclic-thrash-quarantined diagnostic, got: {err_text}"
        );
        assert_eq!(
            upstream.calls(),
            5,
            "quarantined thrash call must never reach upstream"
        );

        // 2) Supplying a progressing stateProgressDigestHex breaks the cycle cleanly.
        let progress_cid = blake3_cid(b"i7-test-progress", b"cursor-2");
        let resumed = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "read_b",
                    "arguments": { "key": "k2" },
                    "_meta": { "daemonMesh/stateProgressDigestHex": progress_cid.to_hex() }
                }
            }))
            .await
            .expect("progressing resp");
        assert_eq!(resumed["result"]["_meta"]["outcome"], "permit");
        assert_eq!(upstream.calls(), 6);

        // 3) IntegerMorseSpendGate defers sudden spend jump and allows sustained step confirmation.
        for (id, cents) in [(8, 100), (9, 105)] {
            let r = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "pay_item", "arguments": { "amountCents": cents } }
                }))
                .await
                .expect("nominal pay");
            assert_eq!(r["result"]["_meta"]["outcome"], "permit");
        }
        assert_eq!(upstream.calls(), 8);

        let deferred = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "pay_item", "arguments": { "amountCents": 40_000 } }
            }))
            .await
            .expect("deferred spike");
        assert_eq!(deferred["result"]["isError"], true);
        assert_eq!(deferred["result"]["_meta"]["outcome"], "lease-denied");
        let defer_text = deferred["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            defer_text.contains("morse-spend-impulse-deferred"),
            "expected morse-spend-impulse-deferred diagnostic, got: {defer_text}"
        );
        assert_eq!(upstream.calls(), 8);

        // Follow-up at 110 rejects the isolated 40_000 spike and executes cleanly.
        let recovered = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "pay_item", "arguments": { "amountCents": 110 } }
            }))
            .await
            .expect("recovered pay");
        assert_eq!(recovered["result"]["_meta"]["outcome"], "permit");
        assert_eq!(upstream.calls(), 9);

        // 4) Verify on-disk DMR1 CausalReceiptJournal hash chain integrity and LeaseDenied records.
        let records = journal.read_all().expect("read journal");
        assert_eq!(records.len(), 11);
        assert_eq!(records[5].record.outcome, ReceiptOutcomeKind::LeaseDenied);
        assert_eq!(records[9].record.outcome, ReceiptOutcomeKind::LeaseDenied);

        let report = CausalReceiptJournal::verify_file(&journal_path).expect("verify dmr1 file");
        assert_eq!(report.entry_count, 11);

        let _ = std::fs::remove_file(&journal_path);
        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn i7_dyadic_banach_guard_end_to_end_and_cedar_projection() {
        use crate::continuity_guard::DyadicBanachConfig;
        use crate::descriptor_pin::ToolAnnotations;

        let fx = GuardTestHarness::new(209);
        let cedar = r#"
@id("permit-all-i7-v2")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  true
};

@id("forbid-gated-tool-high-besov")
forbid (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "pay_gated" && context.besovPeakQ16 > 50000 && context.cascadeChiralityQ16 > 0
};
"#;
        let node = fx.spawn_guard_node(Some(cedar)).await;

        let read_tool = ToolDescriptor {
            name: "read_slot".to_owned(),
            title: None,
            description: "Read-only slot lookup".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "slot": { "type": "string" } },
                "required": ["slot"],
                "additionalProperties": false
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };
        let pay_item = ToolDescriptor {
            name: "pay_item".to_owned(),
            title: None,
            description: "Spend-tracked payment tool".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "amountCents": { "type": "integer", "minimum": 1 } },
                "required": ["amountCents"],
                "additionalProperties": false
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(false),
                destructive_hint: Some(false),
                idempotent_hint: Some(false),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };
        let pay_gated = ToolDescriptor {
            name: "pay_gated".to_owned(),
            title: None,
            description: "Cedar Besov-gated spend tool".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": { "amountCents": { "type": "integer", "minimum": 1 } },
                "required": ["amountCents"],
                "additionalProperties": false
            }),
            output_schema: None,
            annotations: ToolAnnotations {
                title: None,
                read_only_hint: Some(false),
                destructive_hint: Some(false),
                idempotent_hint: Some(false),
                open_world_hint: Some(false),
            },
            icons: Vec::new(),
        };

        let upstream = Arc::new(MockUpstream::new(
            "i7_v2_srv",
            ProtocolEra::Stateful2025_11_25,
            vec![read_tool, pay_item, pay_gated],
        ));
        let mut upstreams: BTreeMap<String, Arc<dyn UpstreamBackend>> = BTreeMap::new();
        upstreams.insert("i7_v2_srv".to_owned(), upstream.clone());

        let policy = SessionBudgetPolicy {
            dyadic_banach_gate: Some(DyadicBanachConfig::default()),
            ..SessionBudgetPolicy::default()
        };
        let ledger = Arc::new(SessionLeaseLedger::new(policy));

        let journal_path = std::env::temp_dir().join(format!(
            "mesh_guard_i7_v2_e2e_{}_{}.dmr1",
            std::process::id(),
            fx.salt
        ));
        let _ = std::fs::remove_file(&journal_path);
        let journal = Arc::new(CausalReceiptJournal::open(&journal_path).expect("open dmr1"));

        let mut cfg = ReferenceMonitorConfig::default();
        cfg.amount_param_keys
            .insert("pay_item".to_owned(), "amountCents".to_owned());
        cfg.amount_param_keys
            .insert("pay_gated".to_owned(), "amountCents".to_owned());

        let proxy = ReferenceMonitorProxy::new(
            Arc::clone(&node),
            upstreams,
            Arc::clone(&ledger),
            Arc::clone(&journal),
            Some(default_auth_provider(&fx)),
            cfg,
        )
        .expect("construct monitor");
        proxy.reconcile_all().await.expect("reconcile");

        // 1) Drive a k = 5 zero-sink loop through ReferenceMonitorProxy until Banach quarantine fires.
        let mut saw_banach_thrash = false;
        let mut req_id = 1u64;
        for step in 0..15usize {
            let slot = format!("s{}", step % 5);
            let resp = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": { "name": "read_slot", "arguments": { "slot": slot } }
                }))
                .await
                .expect("jsonrpc resp");
            req_id += 1;
            if resp["result"]["isError"] == true {
                assert_eq!(resp["result"]["_meta"]["outcome"], "lease-denied");
                let text = resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default();
                assert!(
                    text.contains("banach-quasi-periodic-quarantined"),
                    "expected banach-quasi-periodic-quarantined diagnostic, got: {text}"
                );
                saw_banach_thrash = true;
                break;
            }
            assert_eq!(resp["result"]["_meta"]["outcome"], "permit");
        }
        assert!(saw_banach_thrash, "k=5 zero-sink loop must quarantine");
        let calls_after_thrash = upstream.calls();

        // 2) Progressing stateProgressDigestHex breaks the revisit loop cleanly.
        let progress_cid = blake3_cid(b"i7-v2-progress", b"epoch-next");
        let resumed = proxy
            .handle_jsonrpc_value(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "read_slot",
                    "arguments": { "slot": "s0" },
                    "_meta": { "daemonMesh/stateProgressDigestHex": progress_cid.to_hex() }
                }
            }))
            .await
            .expect("progressing resp");
        req_id += 1;
        assert_eq!(resumed["result"]["_meta"]["outcome"], "permit");
        assert_eq!(upstream.calls(), calls_after_thrash + 1);

        // 3) Drive a multi-scale spend staircase until Cedar besovPeakQ16 projection forbids
        //    `pay_gated`, and continued ramp triggers `banach-spend-impulse-deferred`.
        let mut saw_cedar_besov_deny = false;
        let mut saw_banach_spend_defer = false;
        for step in 0..12i64 {
            let cents = 250 + step * 250;
            let resp = proxy
                .handle_jsonrpc_value(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": { "name": "pay_item", "arguments": { "amountCents": cents } }
                }))
                .await
                .expect("spend resp");
            req_id += 1;
            if resp["result"]["isError"] == true {
                assert_eq!(resp["result"]["_meta"]["outcome"], "lease-denied");
                let text = resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default();
                assert!(
                    text.contains("banach-spend-impulse-deferred"),
                    "expected banach-spend-impulse-deferred diagnostic, got: {text}"
                );
                saw_banach_spend_defer = true;
                break;
            }
            if !saw_cedar_besov_deny
                && let Some((peak, chirality)) = ledger.dyadic_banach_metrics()
                && peak > 50_000
                && chirality > 0
            {
                let gated_resp = proxy
                    .handle_jsonrpc_value(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": { "name": "pay_gated", "arguments": { "amountCents": 100 } }
                    }))
                    .await
                    .expect("gated resp");
                req_id += 1;
                assert_eq!(gated_resp["result"]["isError"], true);
                assert_eq!(gated_resp["result"]["_meta"]["outcome"], "deny");
                saw_cedar_besov_deny = true;
            }
        }
        assert!(
            saw_cedar_besov_deny,
            "Cedar policy must observe projected besovPeakQ16 and cascadeChiralityQ16"
        );
        assert!(
            saw_banach_spend_defer,
            "multi-scale spend staircase must trigger banach-spend-impulse-deferred"
        );

        // 4) Verify on-disk DMR1 hash chain integrity.
        let report = CausalReceiptJournal::verify_file(&journal_path).expect("verify dmr1");
        assert!(report.entry_count >= 10);

        let _ = std::fs::remove_file(&journal_path);
        drop(proxy);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }
}
