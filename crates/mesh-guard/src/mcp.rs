//! Local Model Context Protocol (MCP) JSON-RPC 2.0 server over `AsyncBufRead`/`AsyncWrite`
//! (supporting both `stdio` and local TCP loopback listeners).
//!
//! Handles `initialize`, `notifications/initialized`, `tools/list`, and `tools/call` with
//! either inline `_mesh` capability/oracle authorization envelopes or a pluggable local
//! [`AuthContextProvider`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mesh_iroh::wire::InvokeMeta;
use mesh_iroh::{DaemonNode, SessionBinding};
use mesh_oracle::OracleQuorumReport;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sim_core::{
    CapabilityBundle, DecisionKind, ParamSchema, Scope, Tier, decode_hex, decode_hex_32,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{debug, warn};

use crate::{GuardError, LocalToolGuardrail};

/// Supported Model Context Protocol revision string.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Server identifier advertised in MCP `initialize` responses.
pub const MCP_SERVER_NAME: &str = "daemon-mesh-guard";

/// Server version advertised in MCP `initialize` responses.
pub const MCP_SERVER_VERSION: &str = "0.1.0";

/// Maximum accepted JSON-RPC line length (256 KiB) to bound memory per MCP frame.
pub const MAX_MCP_LINE_BYTES: usize = 256 * 1024;

/// Decoded per-call cryptographic authorization context fed into [`LocalToolGuardrail`].
#[derive(Debug, Clone)]
pub struct ResolvedAuthContext {
    pub binding: SessionBinding,
    pub meta: InvokeMeta,
    pub bundle: CapabilityBundle,
    pub oracle_report: Option<OracleQuorumReport>,
}

/// Optional local credential provider supplying default [`ResolvedAuthContext`] when an MCP
/// `tools/call` request omits an inline `_mesh` envelope.
pub trait AuthContextProvider: Send + Sync + fmt::Debug {
    /// Resolve the authorization context for invoking `tool_name` with `arguments`.
    fn resolve(
        &self,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<ResolvedAuthContext, GuardError>;
}

/// Static [`AuthContextProvider`] binding a single pre-constructed [`ResolvedAuthContext`]
/// with a monotonic atomic `request_id` counter.
#[derive(Debug)]
pub struct StaticAuthContextProvider {
    template: ResolvedAuthContext,
    next_request_id: AtomicU64,
}

impl StaticAuthContextProvider {
    /// Construct a `StaticAuthContextProvider` starting at `template.meta.request_id.max(1)`.
    #[must_use]
    pub fn new(template: ResolvedAuthContext) -> Self {
        let start = template.meta.request_id.max(1);
        Self {
            template,
            next_request_id: AtomicU64::new(start),
        }
    }
}

impl AuthContextProvider for StaticAuthContextProvider {
    fn resolve(
        &self,
        _tool_name: &str,
        _arguments: &Value,
    ) -> Result<ResolvedAuthContext, GuardError> {
        let mut ctx = self.template.clone();
        ctx.meta.request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        Ok(ctx)
    }
}

/// JSON-serializable mirror of [`InvokeMeta`] accepted inside MCP `tools/call` `_mesh.meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpInvokeMeta {
    pub request_id: u64,
    pub target_resource_id: u64,
    pub tier: Tier,
    #[serde(default)]
    pub policy_forbid_flag: bool,
    #[serde(default)]
    pub required_scope: Option<Scope>,
    #[serde(default)]
    pub manifest_epoch: Option<u64>,
    #[serde(default)]
    pub intent_root_epoch: Option<u64>,
}

impl From<McpInvokeMeta> for InvokeMeta {
    fn from(m: McpInvokeMeta) -> Self {
        Self {
            request_id: m.request_id,
            target_resource_id: m.target_resource_id,
            tier: m.tier,
            policy_forbid_flag: m.policy_forbid_flag,
            required_scope: m.required_scope,
            manifest_epoch: m.manifest_epoch,
            intent_root_epoch: m.intent_root_epoch,
        }
    }
}

impl From<&InvokeMeta> for McpInvokeMeta {
    fn from(m: &InvokeMeta) -> Self {
        Self {
            request_id: m.request_id,
            target_resource_id: m.target_resource_id,
            tier: m.tier,
            policy_forbid_flag: m.policy_forbid_flag,
            required_scope: m.required_scope.clone(),
            manifest_epoch: m.manifest_epoch,
            intent_root_epoch: m.intent_root_epoch,
        }
    }
}

/// Inline `_mesh` authorization envelope carried inside MCP `tools/call` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpMeshAuth {
    pub bundle_cbor_hex: String,
    pub meta: McpInvokeMeta,
    #[serde(default)]
    pub oracle_report_cbor_hex: Option<String>,
    pub presenter_endpoint_hex: String,
}

impl McpMeshAuth {
    /// Decode hex-encoded CBOR and Ed25519 endpoint bytes into a [`ResolvedAuthContext`].
    pub fn decode(&self) -> Result<ResolvedAuthContext, GuardError> {
        let endpoint_bytes = decode_hex_32(&self.presenter_endpoint_hex)
            .map_err(|e| GuardError::Protocol(format!("invalid presenterEndpointHex: {e}")))?;
        let bundle_bytes = decode_hex(&self.bundle_cbor_hex)
            .map_err(|e| GuardError::Protocol(format!("invalid bundleCborHex: {e}")))?;
        let bundle = CapabilityBundle::decode_dag_cbor(&bundle_bytes)?;

        let oracle_report = match &self.oracle_report_cbor_hex {
            Some(hex_str) => {
                let raw = decode_hex(hex_str).map_err(|e| {
                    GuardError::Protocol(format!("invalid oracleReportCborHex: {e}"))
                })?;
                Some(OracleQuorumReport::decode_dag_cbor(&raw)?)
            }
            None => None,
        };

        Ok(ResolvedAuthContext {
            binding: SessionBinding::Ed25519EndpointId(endpoint_bytes),
            meta: InvokeMeta::from(self.meta.clone()),
            bundle,
            oracle_report,
        })
    }
}

/// Convert a `sim_core::ParamSchema` into a standard JSON Schema Draft-07 object for MCP `tools/list`.
#[must_use]
pub fn param_schema_to_json_schema(schema: &ParamSchema) -> Value {
    let mut properties = Map::new();
    for req_key in &schema.required_keys {
        if !schema.numeric_bounds.contains_key(req_key) {
            properties.insert(req_key.clone(), json!({}));
        }
    }
    for (key, bound) in &schema.numeric_bounds {
        properties.insert(
            key.clone(),
            json!({
                "type": "number",
                "minimum": bound.min,
                "maximum": bound.max,
            }),
        );
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": schema.required_keys,
        "additionalProperties": schema.allow_additional_properties,
    })
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

fn jsonrpc_ok(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
    .to_string()
}

/// MCP JSON-RPC 2.0 server wrapping a live [`DaemonNode`] and [`LocalToolGuardrail`].
#[derive(Debug, Clone)]
pub struct McpGuardServer {
    node: Arc<DaemonNode>,
    guardrail: Arc<LocalToolGuardrail>,
    default_auth: Option<Arc<dyn AuthContextProvider>>,
}

impl McpGuardServer {
    /// Create a new `McpGuardServer` requiring inline `_mesh` auth unless a default provider is attached.
    #[must_use]
    pub const fn new(node: Arc<DaemonNode>, guardrail: Arc<LocalToolGuardrail>) -> Self {
        Self {
            node,
            guardrail,
            default_auth: None,
        }
    }

    /// Attach a default [`AuthContextProvider`] used when `tools/call` omits `_mesh`.
    #[must_use]
    pub fn with_default_auth(mut self, provider: Arc<dyn AuthContextProvider>) -> Self {
        self.default_auth = Some(provider);
        self
    }

    /// Process a single JSON-RPC 2.0 request line, returning `None` for notifications.
    #[must_use]
    pub fn handle_request_line(&self, line: &str) -> Option<String> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => {
                return Some(jsonrpc_err(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
            }
        };

        if req.jsonrpc != "2.0" {
            return Some(jsonrpc_err(
                req.id.unwrap_or(Value::Null),
                -32600,
                format!("invalid jsonrpc version '{}'", req.jsonrpc),
            ));
        }

        // JSON-RPC notifications (no `id`) receive no response.
        if req.method == "notifications/initialized" || req.id.is_none() {
            debug!(method = %req.method, "handled MCP notification");
            return None;
        }
        let id = req.id.unwrap_or(Value::Null);

        match req.method.as_str() {
            "initialize" => Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION,
                    }
                }),
            )),

            "tools/list" => {
                let tools: Vec<Value> = self
                    .guardrail
                    .tools()
                    .values()
                    .map(|spec| {
                        json!({
                            "name": spec.name,
                            "description": spec.description,
                            "inputSchema": param_schema_to_json_schema(&spec.param_schema),
                        })
                    })
                    .collect();
                Some(jsonrpc_ok(id, json!({ "tools": tools })))
            }

            "tools/call" => Some(self.handle_tools_call(id, req.params)),

            other => Some(jsonrpc_err(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    fn handle_tools_call(&self, id: Value, params: Option<Value>) -> String {
        let Some(mut params_obj) = params.and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        }) else {
            return jsonrpc_err(id, -32602, "tools/call params must be a JSON object");
        };

        let Some(tool_name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            return jsonrpc_err(id, -32602, "tools/call missing string field 'name'");
        };

        let mut arguments = params_obj
            .remove("arguments")
            .unwrap_or_else(|| Value::Object(Map::new()));

        // Accept `_mesh` either at top-level `params._mesh` or nested inside `arguments._mesh`.
        let inline_mesh_val = params_obj.remove("_mesh").or_else(|| {
            arguments
                .as_object_mut()
                .and_then(|arg_map| arg_map.remove("_mesh"))
        });

        let auth_ctx = match inline_mesh_val {
            Some(mesh_val) => {
                let mesh_auth: McpMeshAuth = match serde_json::from_value(mesh_val) {
                    Ok(m) => m,
                    Err(err) => {
                        return jsonrpc_err(id, -32602, format!("invalid _mesh envelope: {err}"));
                    }
                };
                match mesh_auth.decode() {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        return jsonrpc_err(id, -32602, format!("failed to decode _mesh: {err}"));
                    }
                }
            }
            None => match &self.default_auth {
                Some(provider) => match provider.resolve(&tool_name, &arguments) {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        return jsonrpc_err(
                            id,
                            -32602,
                            format!("default AuthContextProvider failed: {err}"),
                        );
                    }
                },
                None => {
                    return jsonrpc_err(
                        id,
                        -32602,
                        "missing _mesh authorization envelope and no default AuthContextProvider configured",
                    );
                }
            },
        };

        match self.guardrail.authorize_and_execute(
            &self.node,
            &auth_ctx.binding,
            &auth_ctx.meta,
            &auth_ctx.bundle,
            &tool_name,
            &arguments,
            auth_ctx.oracle_report.as_ref(),
        ) {
            Ok(outcome) => {
                let is_error = outcome.decision != DecisionKind::Permit;
                let text = if is_error {
                    format!(
                        "Denied ({:?}): {:?}",
                        outcome.deny_reason, outcome.diagnostics
                    )
                } else {
                    serde_json::to_string(&outcome.tool_output.unwrap_or(Value::Null))
                        .unwrap_or_else(|_| "null".to_owned())
                };
                jsonrpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                        "_meta": {
                            "decision": outcome.decision,
                            "denyReason": outcome.deny_reason,
                            "receiptCid": outcome.receipt_cid.to_hex(),
                            "firedPolicies": outcome.fired_policies,
                            "diagnostics": outcome.diagnostics,
                        }
                    }),
                )
            }
            Err(GuardError::Denied {
                reason,
                diagnostics,
            }) => jsonrpc_ok(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Denied ({reason:?}): {diagnostics:?}")
                    }],
                    "isError": true,
                    "_meta": {
                        "decision": DecisionKind::Deny,
                        "denyReason": reason,
                        "receiptCid": Value::Null,
                        "firedPolicies": Vec::<String>::new(),
                        "diagnostics": diagnostics,
                    }
                }),
            ),
            Err(GuardError::Oracle(err)) => jsonrpc_ok(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Oracle verification failed: {err}")
                    }],
                    "isError": true,
                    "_meta": {
                        "decision": DecisionKind::Deny,
                        "denyReason": sim_core::DenyReason::PolicyForbid,
                        "receiptCid": Value::Null,
                        "firedPolicies": Vec::<String>::new(),
                        "diagnostics": [err.to_string()],
                    }
                }),
            ),
            Err(GuardError::UnknownTool(name)) => {
                jsonrpc_err(id, -32602, format!("unknown tool '{name}'"))
            }
            Err(GuardError::A2a(err)) => {
                jsonrpc_err(id, -32602, format!("invalid tool arguments: {err}"))
            }
            Err(err) => jsonrpc_err(id, -32603, err.to_string()),
        }
    }

    /// Serve newline-delimited MCP JSON-RPC 2.0 messages over any async `reader`/`writer` pair.
    pub async fn serve_io<R, W>(&self, mut reader: R, mut writer: W) -> Result<(), GuardError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).await?;
            if bytes_read == 0 {
                break;
            }
            if line.len() > MAX_MCP_LINE_BYTES {
                let err_resp = jsonrpc_err(
                    Value::Null,
                    -32600,
                    format!("frame exceeds MAX_MCP_LINE_BYTES ({MAX_MCP_LINE_BYTES})"),
                );
                writer.write_all(err_resp.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_request_line(trimmed) {
                writer.write_all(resp.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }
}

impl crate::http_transport::HttpJsonRpcHandler for McpGuardServer {
    fn handle(&self, body: Value) -> crate::monitor::BoxFuture<'_, Option<Value>> {
        let line = body.to_string();
        let resp = self
            .handle_request_line(&line)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        Box::pin(async move { resp })
    }
}

/// Serve MCP JSON-RPC 2.0 continuously over a local `tokio::net::TcpListener`, spawning one
/// task per accepted client stream.
pub async fn serve_mcp_tcp(
    listener: TcpListener,
    server: Arc<McpGuardServer>,
) -> Result<(), GuardError> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let (read_half, write_half) = stream.into_split();
            let reader = BufReader::new(read_half);
            if let Err(err) = srv.serve_io(reader, write_half).await {
                warn!(%peer_addr, error = %err, "MCP TCP session ended with error");
            }
        });
    }
}

/// Accept and serve a single TCP MCP client connection to EOF (handy for loopback tests and CLI).
pub async fn serve_mcp_tcp_once(
    listener: TcpListener,
    server: Arc<McpGuardServer>,
) -> Result<(), GuardError> {
    let (stream, _peer_addr) = listener.accept().await?;
    let (read_half, write_half) = stream.into_split();
    let reader = BufReader::new(read_half);
    server.serve_io(reader, write_half).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mesh_iroh::wire::InvokeMeta;
    use serde_json::{Value, json};
    use sim_core::{Tier, encode_hex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::test_support::GuardTestHarness;
    use crate::{LocalToolGuardrail, StaticToolRegistry};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mcp_initialize_list_and_call_permit_and_deny_over_duplex() {
        let fx = GuardTestHarness::new(2);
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

@id("forbid-over-cap")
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
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let exec_calls_clone = Arc::clone(&exec_calls);
        let reg = StaticToolRegistry::new().with_handler("payments.transfer", move |args| {
            exec_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true, "to": args["to"], "amountCents": args["amountCents"] }))
        });
        let guardrail = Arc::new(
            LocalToolGuardrail::new(Arc::new(reg))
                .with_tool(GuardTestHarness::payment_tool_spec(None, None)),
        );
        let server = Arc::new(McpGuardServer::new(Arc::clone(&node), guardrail));

        let (client_io, server_io) = duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let server_task = {
            let srv = Arc::clone(&server);
            tokio::spawn(async move { srv.serve_io(BufReader::new(srv_read), srv_write).await })
        };

        let (cli_read, mut cli_write) = tokio::io::split(client_io);
        let mut cli_lines = BufReader::new(cli_read).lines();

        // 1) initialize
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        cli_write
            .write_all(format!("{init_req}\n").as_bytes())
            .await
            .expect("write init");
        cli_write.flush().await.expect("flush init");
        let init_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

        // 2) notifications/initialized -> must emit NO response before tools/list!
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        cli_write
            .write_all(format!("{notif}\n{list_req}\n").as_bytes())
            .await
            .expect("write notif+list");
        cli_write.flush().await.expect("flush");
        let list_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(list_resp["id"], 2);
        assert_eq!(
            list_resp["result"]["tools"][0]["name"],
            json!("payments.transfer")
        );
        assert_eq!(
            list_resp["result"]["tools"][0]["inputSchema"]["properties"]["amountCents"]["maximum"],
            json!(1_000_000.0)
        );

        let bundle = fx.signed_bundle(7, 0xFF);
        let bundle_hex = encode_hex(&bundle.encode_dag_cbor().expect("encode bundle"));
        let presenter_hex = encode_hex(&fx.kp_presenter.public_key_bytes());

        // 3) tools/call -> Permit (under spend cap)
        let call_permit = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "payments.transfer",
                "arguments": { "to": "did:peer:42", "amountCents": 12000 },
                "_mesh": {
                    "bundleCborHex": bundle_hex,
                    "meta": {
                        "requestId": 100,
                        "targetResourceId": 1,
                        "tier": "Medium"
                    },
                    "presenterEndpointHex": presenter_hex
                }
            }
        });
        cli_write
            .write_all(format!("{call_permit}\n").as_bytes())
            .await
            .expect("write permit");
        cli_write.flush().await.expect("flush");
        let permit_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(permit_resp["id"], 3);
        assert_eq!(permit_resp["result"]["isError"], json!(false));
        assert_eq!(permit_resp["result"]["_meta"]["decision"], json!("Permit"));
        assert!(
            permit_resp["result"]["_meta"]["receiptCid"]
                .as_str()
                .is_some_and(|s| s.len() == 64)
        );
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        // 4) tools/call -> Deny (over spend cap); executor must NOT be called!
        let call_deny = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "payments.transfer",
                "arguments": { "to": "did:peer:42", "amountCents": 99000 },
                "_mesh": {
                    "bundleCborHex": bundle_hex,
                    "meta": {
                        "requestId": 101,
                        "targetResourceId": 1,
                        "tier": "Medium"
                    },
                    "presenterEndpointHex": presenter_hex
                }
            }
        });
        cli_write
            .write_all(format!("{call_deny}\n").as_bytes())
            .await
            .expect("write deny");
        cli_write.flush().await.expect("flush");
        let deny_resp: Value =
            serde_json::from_str(&cli_lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(deny_resp["id"], 4);
        assert_eq!(deny_resp["result"]["isError"], json!(true));
        assert_eq!(deny_resp["result"]["_meta"]["decision"], json!("Deny"));
        assert_eq!(
            deny_resp["result"]["_meta"]["denyReason"],
            json!("PolicyForbid")
        );
        assert_eq!(
            deny_resp["result"]["_meta"]["firedPolicies"],
            json!(["forbid-over-cap"])
        );
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        cli_write.shutdown().await.expect("shutdown duplex write");
        drop(cli_write);
        drop(cli_lines);
        server_task.await.expect("join server").expect("server ok");
        drop(server);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mcp_tcp_loopback_with_default_auth_context_provider() {
        let fx = GuardTestHarness::new(3);
        let node = fx.spawn_guard_node(None).await;
        let reg = StaticToolRegistry::new().with_handler("payments.transfer", |args| {
            Ok(json!({ "echoed": args["amountCents"] }))
        });
        let guardrail = Arc::new(
            LocalToolGuardrail::new(Arc::new(reg))
                .with_tool(GuardTestHarness::payment_tool_spec(None, None)),
        );
        let default_auth = Arc::new(StaticAuthContextProvider::new(ResolvedAuthContext {
            binding: fx.presenter_binding(),
            meta: InvokeMeta::new(1, 1, Tier::Medium),
            bundle: fx.signed_bundle(7, 0xFF),
            oracle_report: None,
        }));
        let server = Arc::new(
            McpGuardServer::new(Arc::clone(&node), guardrail).with_default_auth(default_auth),
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp loopback");
        let addr = listener.local_addr().expect("local addr");
        let srv_task = {
            let srv = Arc::clone(&server);
            tokio::spawn(async move { serve_mcp_tcp_once(listener, srv).await })
        };

        let stream = TcpStream::connect(addr).await.expect("connect tcp");
        let (read_half, mut write_half) = stream.into_split();
        let mut lines = BufReader::new(read_half).lines();

        // Omit `_mesh` — server uses `StaticAuthContextProvider`.
        let call = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "payments.transfer",
                "arguments": { "to": "did:peer:7", "amountCents": 500 }
            }
        });
        write_half
            .write_all(format!("{call}\n").as_bytes())
            .await
            .expect("write");
        write_half.flush().await.expect("flush");

        let resp: Value =
            serde_json::from_str(&lines.next_line().await.expect("read").expect("line"))
                .expect("json");
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["result"]["isError"], json!(false));
        assert_eq!(resp["result"]["_meta"]["decision"], json!("Permit"));

        drop(write_half);
        srv_task.await.expect("join").expect("serve ok");
        drop(server);
        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }
}
