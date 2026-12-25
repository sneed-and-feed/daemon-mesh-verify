//! Dual-era MCP `stdio` child-process supervisor and JSON-RPC 2.0 frame multiplexer.
//!
//! Enforces:
//! - **Environment Isolation (OWASP MCP01):** [`EnvPolicy::ScrubbedAllowlist`] clears the child
//!   environment (`cmd.env_clear()`) and forwards only minimal non-secret OS baseline variables
//!   plus explicitly allowlisted keys and overrides.
//! - **Strict NDJSON Framing:** UTF-8 single-line JSON-RPC 2.0 objects (`<= max_line_bytes`),
//!   rejecting embedded newlines, JSON-RPC batch arrays, and `null` request IDs. Child `stderr`
//!   is drained into a bounded internal buffer and tracing sink — never leaked to parent `stdout`.
//! - **Dual-Era Probe:** Probes modern MCP `2026-07-28` (`server/discover` with
//!   `io.modelcontextprotocol/*` `_meta`) first unless pinned to legacy, falling back cleanly
//!   to stateful `initialize` (`2025-11-25` / `2024-11-05`) + `notifications/initialized`.
//! - **Reverse-Call Containment:** Default-deny [`ReverseCallPolicy::DenyAll`] blocks unmediated
//!   server-initiated requests (`sampling/createMessage`, `roots/list`, `elicitation/create`)
//!   and modern MRTR `resultType == "input_required"` responses fail-closed.
//! - **Reactive Re-Pinning & Teardown:** Signals `notifications/tools/list_changed` via a
//!   [`tokio::sync::watch::Receiver`] generation counter, cancels timed-out requests with
//!   `notifications/cancelled` while suppressing late frames, and fails all in-flight waiters
//!   immediately upon unexpected child EOF/exit.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::GuardError;
use crate::descriptor_pin::{ToolDescriptor, validate_server_id};
use crate::monitor::{BoxFuture, ProtocolEra, UpstreamBackend};

/// Default per-request timeout for upstream `stdio` JSON-RPC calls (30 seconds).
pub const DEFAULT_STDIO_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Default graceful shutdown window between closing child `stdin` and sending kill (2 seconds).
pub const DEFAULT_STDIO_SHUTDOWN_GRACE_MS: u64 = 2_000;

/// Default maximum accepted NDJSON line length from an upstream `stdio` server (256 KiB).
pub const DEFAULT_STDIO_MAX_LINE_BYTES: usize = 256 * 1024;

/// Maximum bounded bytes retained in memory from a child process's `stderr` drain task.
pub const MAX_STDERR_CAPTURE_BYTES: usize = 64 * 1024;

/// Maximum paginated `tools/list` pages accepted from a single upstream server.
const MAX_TOOLS_LIST_PAGES: usize = 64;

/// Maximum cancelled request IDs retained for late-frame suppression.
const MAX_CANCELLED_IDS: usize = 1_024;

/// MCP `2026-07-28` metadata key carrying protocol version.
pub const MCP_META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// MCP `2026-07-28` metadata key carrying client capabilities.
pub const MCP_META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// MCP `2026-07-28` metadata key carrying client identity metadata.
pub const MCP_META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";

/// Minimal non-secret OS environment keys retained under [`EnvPolicy::ScrubbedAllowlist`].
pub const BASELINE_SAFE_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "COMSPEC",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
];

type BoxedAsyncWriter = Box<dyn AsyncWrite + Send + Unpin>;
type PendingMap = BTreeMap<u64, oneshot::Sender<Result<Value, GuardError>>>;

/// Environment isolation policy applied when spawning an upstream MCP child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EnvPolicy {
    /// Clears ambient parent environment (`env_clear`) and passes only minimal OS baseline
    /// variables ([`BASELINE_SAFE_ENV_KEYS`]), explicitly allowlisted `pass_through_keys`, and
    /// `explicit_env` key-value pairs.
    ScrubbedAllowlist {
        #[serde(default)]
        pass_through_keys: BTreeSet<String>,
        #[serde(default)]
        explicit_env: BTreeMap<String, String>,
    },
    /// Explicit opt-in mode inheriting the parent environment and applying overrides.
    InheritWithOverrides(BTreeMap<String, String>),
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self::ScrubbedAllowlist {
            pass_through_keys: BTreeSet::new(),
            explicit_env: BTreeMap::new(),
        }
    }
}

impl EnvPolicy {
    /// Construct a default scrubbed allowlist with no extra pass-through keys or overrides.
    #[must_use]
    pub const fn scrubbed() -> Self {
        Self::ScrubbedAllowlist {
            pass_through_keys: BTreeSet::new(),
            explicit_env: BTreeMap::new(),
        }
    }

    /// Resolve the deterministic child environment map from a caller-supplied host environment.
    #[must_use]
    pub fn resolve_env_from_host(
        &self,
        host_env: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        match self {
            Self::ScrubbedAllowlist {
                pass_through_keys,
                explicit_env,
            } => {
                let mut resolved = BTreeMap::new();
                for (k, v) in host_env {
                    let is_baseline = BASELINE_SAFE_ENV_KEYS
                        .iter()
                        .any(|base| k.eq_ignore_ascii_case(base));
                    if is_baseline || pass_through_keys.contains(k) {
                        resolved.insert(k.clone(), v.clone());
                    }
                }
                for (k, v) in explicit_env {
                    resolved.insert(k.clone(), v.clone());
                }
                resolved
            }
            Self::InheritWithOverrides(overrides) => {
                let mut resolved = host_env.clone();
                for (k, v) in overrides {
                    resolved.insert(k.clone(), v.clone());
                }
                resolved
            }
        }
    }

    /// Apply this isolation policy to a [`tokio::process::Command`].
    pub fn apply_to_command(&self, cmd: &mut Command) {
        match self {
            Self::ScrubbedAllowlist { .. } => {
                let host_env: BTreeMap<String, String> = std::env::vars().collect();
                let resolved = self.resolve_env_from_host(&host_env);
                cmd.env_clear();
                cmd.envs(resolved);
            }
            Self::InheritWithOverrides(overrides) => {
                cmd.envs(overrides);
            }
        }
    }
}

/// Fail-closed policy governing reverse server-to-client requests (legacy `sampling/createMessage`,
/// `roots/list`, `elicitation/create`) and modern MRTR `resultType == "input_required"` responses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReverseCallPolicy {
    /// Reject all server-initiated requests and MRTR `input_required` responses fail-closed.
    #[default]
    DenyAll,
    /// Permit only explicitly named reverse methods (or `"input_required"` for MRTR).
    AllowMethods(BTreeSet<String>),
}

impl ReverseCallPolicy {
    /// Returns `true` iff a legacy server-initiated JSON-RPC `method` is explicitly permitted.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        match self {
            Self::DenyAll => false,
            Self::AllowMethods(allowed) => allowed.contains(method),
        }
    }

    /// Returns `true` iff a modern MRTR `resultType == "input_required"` response is permitted.
    #[must_use]
    pub fn allows_input_required(&self, result: &Value) -> bool {
        match self {
            Self::DenyAll => false,
            Self::AllowMethods(allowed) => {
                if allowed.contains("input_required") {
                    return true;
                }
                if let Some(reqs) = result.get("inputRequests").and_then(Value::as_array)
                    && !reqs.is_empty()
                {
                    return reqs.iter().all(|req| {
                        req.get("method")
                            .or_else(|| req.get("type"))
                            .and_then(Value::as_str)
                            .is_some_and(|m| allowed.contains(m))
                    });
                }
                false
            }
        }
    }
}

const fn default_request_timeout_ms() -> u64 {
    DEFAULT_STDIO_REQUEST_TIMEOUT_MS
}

const fn default_shutdown_grace_ms() -> u64 {
    DEFAULT_STDIO_SHUTDOWN_GRACE_MS
}

const fn default_max_line_bytes() -> usize {
    DEFAULT_STDIO_MAX_LINE_BYTES
}

/// Configuration for an upstream MCP `stdio` child process or stream pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamStdioConfig {
    pub server_id: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env_policy: EnvPolicy,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: usize,
    #[serde(default)]
    pub preferred_era: Option<ProtocolEra>,
    #[serde(default)]
    pub reverse_call_policy: ReverseCallPolicy,
}

impl UpstreamStdioConfig {
    /// Construct a fail-closed default configuration for `server_id` and `command`.
    #[must_use]
    pub fn new(server_id: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            command: command.into(),
            args: Vec::new(),
            cwd: None,
            env_policy: EnvPolicy::default(),
            request_timeout_ms: DEFAULT_STDIO_REQUEST_TIMEOUT_MS,
            shutdown_grace_ms: DEFAULT_STDIO_SHUTDOWN_GRACE_MS,
            max_line_bytes: DEFAULT_STDIO_MAX_LINE_BYTES,
            preferred_era: None,
            reverse_call_policy: ReverseCallPolicy::DenyAll,
        }
    }
}

/// Supervised dual-era MCP `stdio` client supporting concurrent request multiplexing,
/// timeout cancellation, reverse-call containment, and `tools/list_changed` notifications.
pub struct UpstreamStdioClient {
    config: UpstreamStdioConfig,
    era: Arc<Mutex<ProtocolEra>>,
    next_id: AtomicU64,
    pending: Arc<Mutex<PendingMap>>,
    cancelled_ids: Arc<Mutex<BTreeSet<u64>>>,
    writer: Arc<AsyncMutex<Option<BoxedAsyncWriter>>>,
    child: Arc<AsyncMutex<Option<Child>>>,
    tools_changed_tx: watch::Sender<u64>,
    stderr_capture: Arc<Mutex<Vec<u8>>>,
    reader_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    stderr_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for UpstreamStdioClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamStdioClient")
            .field("server_id", &self.config.server_id)
            .field("command", &self.config.command)
            .field("era", &self.current_era())
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl UpstreamStdioClient {
    /// Spawn an upstream MCP server subprocess with isolated environment, piped `stdin`/`stdout`
    /// and drained `stderr`, then run the dual-era startup probe.
    pub async fn spawn(config: UpstreamStdioConfig) -> Result<Self, GuardError> {
        validate_server_id(&config.server_id)?;
        if config.command.trim().is_empty() {
            return Err(GuardError::Protocol(format!(
                "upstream '{}' command must be non-empty",
                config.server_id
            )));
        }

        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref cwd) = config.cwd {
            cmd.current_dir(cwd);
        }
        config.env_policy.apply_to_command(&mut cmd);

        let mut child = cmd.spawn().map_err(|e| {
            GuardError::Protocol(format!(
                "failed to spawn upstream '{}' ({}): {e}",
                config.server_id, config.command
            ))
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            GuardError::Protocol(format!(
                "upstream '{}' stdin pipe unavailable",
                config.server_id
            ))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            GuardError::Protocol(format!(
                "upstream '{}' stdout pipe unavailable",
                config.server_id
            ))
        })?;
        let stderr = child.stderr.take();

        let stderr_capture = Arc::new(Mutex::new(Vec::new()));
        let stderr_task = stderr.map(|mut err_pipe| {
            let capture = Arc::clone(&stderr_capture);
            let server_id = config.server_id.clone();
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                loop {
                    match err_pipe.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(n) => {
                            let slice = &chunk[..n];
                            debug!(
                                server = %server_id,
                                stderr_chunk = %String::from_utf8_lossy(slice),
                                "upstream stdio stderr"
                            );
                            if let Ok(mut buf) = capture.lock()
                                && buf.len() < MAX_STDERR_CAPTURE_BYTES
                            {
                                let remaining = MAX_STDERR_CAPTURE_BYTES - buf.len();
                                let take = n.min(remaining);
                                buf.extend_from_slice(&slice[..take]);
                            }
                        }
                        Err(e) => {
                            debug!(server = %server_id, error = %e, "upstream stderr drain ended");
                            break;
                        }
                    }
                }
            })
        });

        Self::start_with_parts(
            config,
            BufReader::new(stdout),
            Box::new(stdin),
            Some(child),
            stderr_capture,
            stderr_task,
        )
        .await
    }

    /// Construct an [`UpstreamStdioClient`] over arbitrary async `reader` and `writer` streams
    /// (enabling deterministic cross-platform tests over `tokio::io::duplex`), then run the
    /// dual-era startup probe.
    pub async fn from_io<R, W>(
        config: UpstreamStdioConfig,
        reader: R,
        writer: W,
    ) -> Result<Self, GuardError>
    where
        R: AsyncBufRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        validate_server_id(&config.server_id)?;
        Self::start_with_parts(
            config,
            reader,
            Box::new(writer),
            None,
            Arc::new(Mutex::new(Vec::new())),
            None,
        )
        .await
    }

    async fn start_with_parts<R>(
        config: UpstreamStdioConfig,
        mut reader: R,
        writer: BoxedAsyncWriter,
        child: Option<Child>,
        stderr_capture: Arc<Mutex<Vec<u8>>>,
        stderr_task: Option<JoinHandle<()>>,
    ) -> Result<Self, GuardError>
    where
        R: AsyncBufRead + Send + Unpin + 'static,
    {
        let initial_era = config
            .preferred_era
            .unwrap_or(ProtocolEra::Stateless2026_07_28);
        let era = Arc::new(Mutex::new(initial_era));
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(BTreeMap::new()));
        let cancelled_ids: Arc<Mutex<BTreeSet<u64>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let writer = Arc::new(AsyncMutex::new(Some(writer)));
        let (tools_changed_tx, _rx) = watch::channel(0u64);
        let closed = Arc::new(AtomicBool::new(false));

        let r_server_id = config.server_id.clone();
        let r_max_line_bytes = config.max_line_bytes;
        let r_reverse_policy = config.reverse_call_policy.clone();
        let r_era = Arc::clone(&era);
        let r_pending = Arc::clone(&pending);
        let r_cancelled = Arc::clone(&cancelled_ids);
        let r_writer = Arc::clone(&writer);
        let r_tools_tx = tools_changed_tx.clone();
        let r_closed = Arc::clone(&closed);

        let reader_handle = tokio::spawn(async move {
            let reason = loop {
                match read_bounded_line(&mut reader, r_max_line_bytes).await {
                    Ok(None) => {
                        break format!("upstream '{r_server_id}' closed stdout unexpectedly");
                    }
                    Ok(Some(line)) => {
                        if line.is_empty() {
                            continue;
                        }
                        if let Err(proto_err) = handle_inbound_line(
                            &r_server_id,
                            &line,
                            r_max_line_bytes,
                            &r_era,
                            &r_reverse_policy,
                            &r_pending,
                            &r_cancelled,
                            &r_writer,
                            &r_tools_tx,
                        )
                        .await
                        {
                            warn!(
                                server = %r_server_id,
                                error = %proto_err,
                                "upstream stdio protocol framing violation"
                            );
                            fail_all_pending(&r_pending, &proto_err.to_string());
                        }
                    }
                    Err(read_err) => {
                        break format!("upstream '{r_server_id}' stdout read failed: {read_err}");
                    }
                }
            };
            r_closed.store(true, Ordering::SeqCst);
            fail_all_pending(&r_pending, &reason);
        });

        let client = Self {
            config,
            era,
            next_id: AtomicU64::new(1),
            pending,
            cancelled_ids,
            writer,
            child: Arc::new(AsyncMutex::new(child)),
            tools_changed_tx,
            stderr_capture,
            reader_task: Arc::new(AsyncMutex::new(Some(reader_handle))),
            stderr_task: Arc::new(AsyncMutex::new(stderr_task)),
            closed,
        };

        if let Err(err) = client.negotiate_era().await {
            let _ = client.shutdown_internal().await;
            return Err(err);
        }
        Ok(client)
    }

    /// Return a watch receiver whose generation counter increments whenever the upstream server
    /// emits `notifications/tools/list_changed`.
    #[must_use]
    pub fn tools_changed_rx(&self) -> watch::Receiver<u64> {
        self.tools_changed_tx.subscribe()
    }

    /// Return the bounded `stderr` output captured from a spawned child process (UTF-8 lossy).
    #[must_use]
    pub fn captured_stderr(&self) -> String {
        let guard = self
            .stderr_capture
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        String::from_utf8_lossy(&guard).into_owned()
    }

    /// Return the active negotiated [`ProtocolEra`].
    #[must_use]
    pub fn current_era(&self) -> ProtocolEra {
        *self
            .era
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_era(&self, new_era: ProtocolEra) {
        let mut guard = self
            .era
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = new_era;
    }

    /// Run the dual-era startup negotiation:
    /// - Probes modern `2026-07-28` (`server/discover`) unless `preferred_era` pins a legacy era.
    /// - Falls back to stateful `initialize` + `notifications/initialized` if `server/discover`
    ///   is unrecognized and `preferred_era` is not pinned to `Stateless2026_07_28`.
    async fn negotiate_era(&self) -> Result<(), GuardError> {
        match self.config.preferred_era {
            Some(era @ (ProtocolEra::Legacy2024_11_05 | ProtocolEra::Stateful2025_11_25)) => {
                self.negotiate_legacy_initialize(era).await
            }
            preferred => {
                self.set_era(ProtocolEra::Stateless2026_07_28);
                let discover_params = json!({
                    "_meta": {
                        MCP_META_PROTOCOL_VERSION: ProtocolEra::Stateless2026_07_28.as_version_str(),
                        MCP_META_CLIENT_CAPABILITIES: {},
                        MCP_META_CLIENT_INFO: {
                            "name": crate::MCP_SERVER_NAME,
                            "version": crate::MCP_SERVER_VERSION,
                        }
                    }
                });

                match self
                    .send_raw_request("server/discover", discover_params, false)
                    .await
                {
                    Ok(resp) => {
                        if resp.get("result").is_some() {
                            self.set_era(ProtocolEra::Stateless2026_07_28);
                            return Ok(());
                        }
                        if let Some(code) = resp
                            .get("error")
                            .and_then(|e| e.get("code"))
                            .and_then(Value::as_i64)
                            && (-32022..=-32020).contains(&code)
                        {
                            self.set_era(ProtocolEra::Stateless2026_07_28);
                            return Ok(());
                        }
                        if preferred == Some(ProtocolEra::Stateless2026_07_28) {
                            return Err(GuardError::Protocol(format!(
                                "upstream '{}' rejected pinned 2026-07-28 server/discover: {resp}",
                                self.config.server_id
                            )));
                        }
                        self.negotiate_legacy_initialize(ProtocolEra::Stateful2025_11_25)
                            .await
                    }
                    Err(err) => {
                        if preferred == Some(ProtocolEra::Stateless2026_07_28)
                            || self.closed.load(Ordering::SeqCst)
                        {
                            return Err(err);
                        }
                        debug!(
                            server = %self.config.server_id,
                            error = %err,
                            "server/discover probe failed; falling back to legacy initialize"
                        );
                        self.negotiate_legacy_initialize(ProtocolEra::Stateful2025_11_25)
                            .await
                    }
                }
            }
        }
    }

    async fn negotiate_legacy_initialize(
        &self,
        requested_era: ProtocolEra,
    ) -> Result<(), GuardError> {
        self.set_era(requested_era);
        let init_params = json!({
            "protocolVersion": requested_era.as_version_str(),
            "capabilities": {},
            "clientInfo": {
                "name": crate::MCP_SERVER_NAME,
                "version": crate::MCP_SERVER_VERSION,
            }
        });
        let resp = self
            .send_raw_request("initialize", init_params, false)
            .await?;
        let Some(result) = resp.get("result") else {
            return Err(GuardError::Protocol(format!(
                "upstream '{}' initialize failed: {resp}",
                self.config.server_id
            )));
        };

        let negotiated = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .and_then(ProtocolEra::from_version_str)
            .unwrap_or(requested_era);
        self.set_era(negotiated);

        self.send_notification("notifications/initialized", json!({}))
            .await?;
        Ok(())
    }

    /// Send a JSON-RPC 2.0 notification (no `id`) over upstream `stdin`.
    pub async fn send_notification(&self, method: &str, params: Value) -> Result<(), GuardError> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        write_ndjson_frame(&self.writer, &frame, self.config.max_line_bytes).await
    }

    /// Send a JSON-RPC 2.0 request and await the correlated response (or cancel on timeout).
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, GuardError> {
        let resp = self.send_raw_request(method, params, true).await?;
        if let Some(err_obj) = resp.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32603);
            let msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream JSON-RPC error");
            return Err(GuardError::Protocol(format!(
                "upstream '{}' method '{method}' returned JSON-RPC error {code}: {msg}",
                self.config.server_id
            )));
        }
        resp.get("result").cloned().ok_or_else(|| {
            GuardError::Protocol(format!(
                "upstream '{}' method '{method}' response missing 'result' field",
                self.config.server_id
            ))
        })
    }

    async fn send_raw_request(
        &self,
        method: &str,
        mut params: Value,
        inject_modern_meta: bool,
    ) -> Result<Value, GuardError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(GuardError::Protocol(format!(
                "upstream '{}' transport is closed",
                self.config.server_id
            )));
        }

        if inject_modern_meta && self.current_era() == ProtocolEra::Stateless2026_07_28 {
            ensure_modern_meta(&mut params);
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| GuardError::Protocol("pending map lock poisoned".to_owned()))?;
            guard.insert(id, tx);
        }

        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        if let Err(write_err) =
            write_ndjson_frame(&self.writer, &frame, self.config.max_line_bytes).await
        {
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&id);
            }
            return Err(write_err);
        }

        let wait_dur = Duration::from_millis(self.config.request_timeout_ms);
        match timeout(wait_dur, rx).await {
            Ok(Ok(Ok(msg))) => Ok(msg),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_dropped)) => Err(GuardError::Protocol(format!(
                "upstream '{}' closed before responding to '{method}' (id={id})",
                self.config.server_id
            ))),
            Err(_elapsed) => {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&id);
                }
                record_cancelled_id(&self.cancelled_ids, id);
                let _ = self
                    .send_notification(
                        "notifications/cancelled",
                        json!({
                            "requestId": id,
                            "reason": format!(
                                "request timed out after {}ms",
                                self.config.request_timeout_ms
                            ),
                        }),
                    )
                    .await;
                Err(GuardError::Protocol(format!(
                    "upstream '{}' request '{method}' (id={id}) timed out after {}ms",
                    self.config.server_id, self.config.request_timeout_ms
                )))
            }
        }
    }

    async fn list_tools_internal(&self) -> Result<Vec<ToolDescriptor>, GuardError> {
        let mut all_tools = Vec::new();
        let mut cursor: Option<String> = None;

        for _page in 0..MAX_TOOLS_LIST_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let result = self.request("tools/list", params).await?;
            let Some(tools_arr) = result.get("tools").and_then(Value::as_array) else {
                return Err(GuardError::Protocol(format!(
                    "upstream '{}' tools/list result missing 'tools' array",
                    self.config.server_id
                )));
            };
            for item in tools_arr {
                let desc: ToolDescriptor = serde_json::from_value(item.clone()).map_err(|e| {
                    GuardError::Protocol(format!(
                        "upstream '{}' returned malformed ToolDescriptor: {e}",
                        self.config.server_id
                    ))
                })?;
                all_tools.push(desc);
            }
            match result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(next) => cursor = Some(next.to_owned()),
                None => return Ok(all_tools),
            }
        }

        Err(GuardError::Protocol(format!(
            "upstream '{}' tools/list exceeded maximum pagination limit ({MAX_TOOLS_LIST_PAGES})",
            self.config.server_id
        )))
    }

    async fn call_tool_internal(
        &self,
        raw_tool_name: String,
        arguments: Value,
        meta: Option<Value>,
    ) -> Result<Value, GuardError> {
        let mut params = Map::new();
        params.insert("name".to_owned(), Value::String(raw_tool_name.clone()));
        params.insert("arguments".to_owned(), arguments);
        if let Some(m) = meta {
            params.insert("_meta".to_owned(), m);
        }

        let result = self.request("tools/call", Value::Object(params)).await?;
        if result.get("resultType").and_then(Value::as_str) == Some("input_required")
            && !self
                .config
                .reverse_call_policy
                .allows_input_required(&result)
        {
            return Err(GuardError::Protocol(format!(
                "upstream '{}' tool '{raw_tool_name}' returned MRTR resultType 'input_required', denied by reverse call policy",
                self.config.server_id
            )));
        }

        Ok(result)
    }

    async fn shutdown_internal(&self) -> Result<(), GuardError> {
        self.closed.store(true, Ordering::SeqCst);

        // 1. Close upstream `stdin` so graceful servers observe EOF and exit cleanly.
        {
            let mut w = self.writer.lock().await;
            if let Some(mut stream) = w.take() {
                let _ = stream.shutdown().await;
            }
        }

        // 2. Fail any remaining in-flight waiters.
        fail_all_pending(
            &self.pending,
            &format!("upstream '{}' shutting down", self.config.server_id),
        );

        // 3. Wait up to `shutdown_grace_ms` for child exit, then forcefully kill + reap.
        if let Some(mut child) = self.child.lock().await.take() {
            let grace = Duration::from_millis(self.config.shutdown_grace_ms);
            if timeout(grace, child.wait()).await.is_err() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }

        // 4. Reap background reader and stderr tasks cleanly.
        if let Some(handle) = self.reader_task.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = self.stderr_task.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }

        Ok(())
    }
}

impl UpstreamBackend for UpstreamStdioClient {
    fn server_id(&self) -> &str {
        &self.config.server_id
    }

    fn protocol_era(&self) -> ProtocolEra {
        self.current_era()
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<ToolDescriptor>, GuardError>> {
        Box::pin(self.list_tools_internal())
    }

    fn call_tool(
        &self,
        raw_tool_name: String,
        arguments: Value,
        meta: Option<Value>,
    ) -> BoxFuture<'_, Result<Value, GuardError>> {
        Box::pin(self.call_tool_internal(raw_tool_name, arguments, meta))
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), GuardError>> {
        Box::pin(self.shutdown_internal())
    }
}

fn ensure_modern_meta(params: &mut Value) {
    if !params.is_object() {
        *params = Value::Object(Map::new());
    }
    let Some(obj) = params.as_object_mut() else {
        return;
    };
    let meta_entry = obj
        .entry("_meta".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !meta_entry.is_object() {
        *meta_entry = Value::Object(Map::new());
    }
    if let Some(meta_obj) = meta_entry.as_object_mut() {
        meta_obj
            .entry(MCP_META_PROTOCOL_VERSION.to_owned())
            .or_insert_with(|| {
                Value::String(ProtocolEra::Stateless2026_07_28.as_version_str().to_owned())
            });
        meta_obj
            .entry(MCP_META_CLIENT_CAPABILITIES.to_owned())
            .or_insert_with(|| json!({}));
    }
}

fn record_cancelled_id(cancelled_ids: &Arc<Mutex<BTreeSet<u64>>>, id: u64) {
    if let Ok(mut set) = cancelled_ids.lock() {
        if set.len() >= MAX_CANCELLED_IDS
            && let Some(&oldest) = set.first()
        {
            set.remove(&oldest);
        }
        set.insert(id);
    }
}

fn fail_all_pending(pending: &Arc<Mutex<PendingMap>>, reason: &str) {
    if let Ok(mut map) = pending.lock() {
        let drained: Vec<(u64, oneshot::Sender<Result<Value, GuardError>>)> =
            std::mem::take(&mut *map).into_iter().collect();
        for (_id, tx) in drained {
            let _ = tx.send(Err(GuardError::Protocol(reason.to_owned())));
        }
    }
}

async fn write_ndjson_frame(
    writer: &Arc<AsyncMutex<Option<BoxedAsyncWriter>>>,
    frame: &Value,
    max_line_bytes: usize,
) -> Result<(), GuardError> {
    let encoded = serde_json::to_string(frame)?;
    if encoded.contains('\n') || encoded.contains('\r') {
        return Err(GuardError::Protocol(
            "NDJSON frame contains forbidden embedded newline".to_owned(),
        ));
    }
    if encoded.len() > max_line_bytes {
        return Err(GuardError::Protocol(format!(
            "outbound NDJSON frame ({} bytes) exceeds max_line_bytes ({max_line_bytes})",
            encoded.len()
        )));
    }

    let mut guard = writer.lock().await;
    let Some(stream) = guard.as_mut() else {
        return Err(GuardError::Protocol(
            "upstream stdio writer is closed".to_owned(),
        ));
    };
    stream.write_all(encoded.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Read a single UTF-8 NDJSON line bounded strictly to `max_bytes` (excluding trailing `\r\n`).
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, GuardError> {
    let mut raw = Vec::new();
    let hard_cap = max_bytes.saturating_add(2);

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if raw.len().saturating_add(nl_pos) > hard_cap {
                reader.consume(nl_pos + 1);
                return Err(GuardError::Protocol(format!(
                    "inbound NDJSON frame exceeds max_line_bytes ({max_bytes})"
                )));
            }
            raw.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = available.len();
        if raw.len().saturating_add(chunk_len) > hard_cap {
            reader.consume(chunk_len);
            return Err(GuardError::Protocol(format!(
                "inbound NDJSON frame exceeds max_line_bytes ({max_bytes})"
            )));
        }
        raw.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    if raw.len() > max_bytes {
        return Err(GuardError::Protocol(format!(
            "inbound NDJSON frame ({} bytes) exceeds max_line_bytes ({max_bytes})",
            raw.len()
        )));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|_| GuardError::Protocol("inbound NDJSON frame is not valid UTF-8".to_owned()))
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_line(
    server_id: &str,
    line: &str,
    max_line_bytes: usize,
    era: &Arc<Mutex<ProtocolEra>>,
    reverse_call_policy: &ReverseCallPolicy,
    pending: &Arc<Mutex<PendingMap>>,
    cancelled_ids: &Arc<Mutex<BTreeSet<u64>>>,
    writer: &Arc<AsyncMutex<Option<BoxedAsyncWriter>>>,
    tools_changed_tx: &watch::Sender<u64>,
) -> Result<(), GuardError> {
    let val: Value = serde_json::from_str(line).map_err(|e| {
        GuardError::Protocol(format!("upstream '{server_id}' emitted invalid JSON: {e}"))
    })?;

    if val.is_array() {
        return Err(GuardError::Protocol(format!(
            "upstream '{server_id}' emitted forbidden JSON-RPC batch array"
        )));
    }
    let Some(obj) = val.as_object() else {
        return Err(GuardError::Protocol(format!(
            "upstream '{server_id}' emitted non-object JSON-RPC frame"
        )));
    };

    if let Some(id_val) = obj.get("id")
        && id_val.is_null()
    {
        return Err(GuardError::Protocol(format!(
            "upstream '{server_id}' emitted forbidden null JSON-RPC id"
        )));
    }

    let method = obj.get("method").and_then(Value::as_str);
    let id_val = obj.get("id");

    match (method, id_val) {
        // Server-initiated JSON-RPC request (`method` + non-null `id`).
        (Some(req_method), Some(req_id)) => {
            let current_era = *era.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let denial_msg = if current_era == ProtocolEra::Stateless2026_07_28 {
                Some(format!(
                    "server-initiated request '{req_method}' is forbidden in stateless MCP 2026-07-28 mode"
                ))
            } else if !reverse_call_policy.allows_method(req_method) {
                Some(format!(
                    "reverse server-to-client request '{req_method}' denied by reference monitor policy"
                ))
            } else {
                None
            };

            let reply = match denial_msg {
                Some(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": msg,
                    }
                }),
                None => {
                    // Explicitly allowed reverse method: provide safe empty response for
                    // `roots/list`, or explicit unsupported error for unconfigured methods.
                    if req_method == "roots/list" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": { "roots": [] }
                        })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": format!("reverse method '{req_method}' has no local handler"),
                            }
                        })
                    }
                }
            };
            let _ = write_ndjson_frame(writer, &reply, max_line_bytes).await;
            Ok(())
        }
        // Server notification (`method` without `id`).
        (Some(notif_method), None) => {
            if notif_method == "notifications/tools/list_changed" {
                tools_changed_tx.send_modify(|generation| {
                    *generation = generation.saturating_add(1);
                });
            } else {
                debug!(
                    server = %server_id,
                    method = notif_method,
                    "received upstream MCP notification"
                );
            }
            Ok(())
        }
        // Response to an in-flight client request (`id` without `method`).
        (None, Some(resp_id)) => {
            let Some(id_num) = resp_id.as_u64() else {
                return Err(GuardError::Protocol(format!(
                    "upstream '{server_id}' returned non-u64 response id: {resp_id}"
                )));
            };
            if let Ok(mut cancelled) = cancelled_ids.lock()
                && cancelled.remove(&id_num)
            {
                debug!(
                    server = %server_id,
                    request_id = id_num,
                    "dropped late response for cancelled request"
                );
                return Ok(());
            }
            let waiter = pending.lock().ok().and_then(|mut map| map.remove(&id_num));
            if let Some(tx) = waiter {
                let _ = tx.send(Ok(val));
            } else {
                debug!(
                    server = %server_id,
                    request_id = id_num,
                    "ignored unmatched upstream response id"
                );
            }
            Ok(())
        }
        (None, None) => Err(GuardError::Protocol(format!(
            "upstream '{server_id}' emitted JSON-RPC object missing both 'method' and 'id'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};

    use super::*;

    type DuplexReader = BufReader<tokio::io::ReadHalf<DuplexStream>>;
    type DuplexWriter = tokio::io::WriteHalf<DuplexStream>;

    fn make_duplex_pair() -> (DuplexReader, DuplexWriter, DuplexReader, DuplexWriter) {
        let (c_to_s_w, c_to_s_r) = duplex(64 * 1024);
        let (s_to_c_w, s_to_c_r) = duplex(64 * 1024);
        let (_unused_r1, client_w) = tokio::io::split(c_to_s_w);
        let (server_r, _unused_w1) = tokio::io::split(c_to_s_r);
        let (_unused_r2, server_w) = tokio::io::split(s_to_c_w);
        let (client_r, _unused_w2) = tokio::io::split(s_to_c_r);
        (
            BufReader::new(client_r),
            client_w,
            BufReader::new(server_r),
            server_w,
        )
    }

    async fn write_line(w: &mut tokio::io::WriteHalf<DuplexStream>, val: &Value) {
        let mut s = serde_json::to_string(val).unwrap();
        s.push('\n');
        w.write_all(s.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    }

    async fn read_json_line(r: &mut BufReader<tokio::io::ReadHalf<DuplexStream>>) -> Option<Value> {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.unwrap();
        if n == 0 {
            return None;
        }
        Some(serde_json::from_str(line.trim()).unwrap())
    }

    #[tokio::test]
    async fn dual_era_probe_modern_2026_07_28_and_tools_roundtrip() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            // 1. Expect `server/discover` carrying 2026-07-28 _meta.
            let discover = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(discover["method"], "server/discover");
            assert_eq!(
                discover["params"]["_meta"][MCP_META_PROTOCOL_VERSION],
                "2026-07-28"
            );
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": discover["id"],
                    "result": {
                        "resultType": "complete",
                        "capabilities": { "tools": { "listChanged": true } }
                    }
                }),
            )
            .await;

            // 2. Expect `tools/list` with injected 2026-07-28 _meta.
            let list_req = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(list_req["method"], "tools/list");
            assert_eq!(
                list_req["params"]["_meta"][MCP_META_PROTOCOL_VERSION],
                "2026-07-28"
            );
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": list_req["id"],
                    "result": {
                        "resultType": "complete",
                        "tools": [{
                            "name": "read_file",
                            "title": "Read File",
                            "description": "Reads a workspace file.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "path": { "type": "string" } },
                                "required": ["path"]
                            },
                            "outputSchema": {
                                "type": "object",
                                "properties": { "body": { "type": "string" } }
                            },
                            "annotations": { "readOnlyHint": true, "destructiveHint": false },
                            "icons": [{ "src": "https://example.com/fs.svg" }]
                        }]
                    }
                }),
            )
            .await;

            // 3. Expect `tools/call`.
            let call_req = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(call_req["method"], "tools/call");
            assert_eq!(call_req["params"]["name"], "read_file");
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": call_req["id"],
                    "result": {
                        "resultType": "complete",
                        "structuredContent": { "body": "hello" }
                    }
                }),
            )
            .await;
        });

        let cfg = UpstreamStdioConfig::new("fs", "mock");
        let client = UpstreamStdioClient::from_io(cfg, client_r, client_w)
            .await
            .expect("connect modern 2026-07-28");
        assert_eq!(client.protocol_era(), ProtocolEra::Stateless2026_07_28);

        let tools = client.list_tools().await.expect("list tools");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "read_file");
        assert_eq!(tools[0].title.as_deref(), Some("Read File"));
        assert!(tools[0].output_schema.is_some());
        assert_eq!(tools[0].annotations.read_only_hint, Some(true));
        assert_eq!(tools[0].icons.len(), 1);

        let out = client
            .call_tool("read_file".to_owned(), json!({ "path": "README.md" }), None)
            .await
            .expect("call tool");
        assert_eq!(out["structuredContent"]["body"], "hello");

        client.shutdown().await.expect("shutdown");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dual_era_fallback_to_legacy_2025_11_25_and_deny_reverse_sampling() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            // 1. Reject `server/discover` with -32601 -> triggers legacy fallback.
            let discover = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(discover["method"], "server/discover");
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": discover["id"],
                    "error": { "code": -32601, "message": "Method not found" }
                }),
            )
            .await;

            // 2. Expect `initialize` + `notifications/initialized`.
            let init = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(init["method"], "initialize");
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": init["id"],
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": { "listChanged": true } },
                        "serverInfo": { "name": "legacy-srv", "version": "1.0" }
                    }
                }),
            )
            .await;

            let initialized = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(initialized["method"], "notifications/initialized");
            assert!(initialized.get("id").is_none());

            // 3. Server emits unsolicited `sampling/createMessage` request -> MUST be denied with -32601.
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": "srv-req-1",
                    "method": "sampling/createMessage",
                    "params": { "messages": [] }
                }),
            )
            .await;
            let deny_reply = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(deny_reply["id"], "srv-req-1");
            assert_eq!(deny_reply["error"]["code"], -32601);

            // 4. Server emits `notifications/tools/list_changed`.
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                }),
            )
            .await;

            // Keep pipe open until client shuts down.
            let _ = read_json_line(&mut server_r).await;
        });

        let cfg = UpstreamStdioConfig::new("legacy", "mock");
        let client = UpstreamStdioClient::from_io(cfg, client_r, client_w)
            .await
            .expect("fallback initialize");
        assert_eq!(client.protocol_era(), ProtocolEra::Stateful2025_11_25);

        let mut rx = client.tools_changed_rx();
        timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("watch changed timely")
            .expect("watch channel open");
        assert_eq!(*rx.borrow(), 1);

        client.shutdown().await.expect("shutdown");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_out_of_order_multiplexing_and_mrtr_input_required_denial() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            let discover = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": discover["id"], "result": { "resultType": "complete" } }),
            )
            .await;

            // Receive two concurrent calls and reply out-of-order (second first, then first).
            let req1 = read_json_line(&mut server_r).await.unwrap();
            let req2 = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req2["id"],
                    "result": { "resultType": "complete", "echo": req2["params"]["arguments"]["n"] }
                }),
            )
            .await;
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req1["id"],
                    "result": { "resultType": "complete", "echo": req1["params"]["arguments"]["n"] }
                }),
            )
            .await;

            // Third call returns MRTR `input_required` -> must fail closed under default policy.
            let req3 = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req3["id"],
                    "result": {
                        "resultType": "input_required",
                        "inputRequests": [{ "type": "elicitation", "prompt": "confirm" }]
                    }
                }),
            )
            .await;
        });

        let cfg = UpstreamStdioConfig::new("mux", "mock");
        let client = Arc::new(
            UpstreamStdioClient::from_io(cfg, client_r, client_w)
                .await
                .expect("connect"),
        );

        let c1 = Arc::clone(&client);
        let c2 = Arc::clone(&client);
        let (r1, r2) = tokio::join!(
            c1.call_tool("echo".to_owned(), json!({ "n": 1 }), None),
            c2.call_tool("echo".to_owned(), json!({ "n": 2 }), None),
        );
        assert_eq!(r1.expect("call 1")["echo"], 1);
        assert_eq!(r2.expect("call 2")["echo"], 2);

        let mrtr = client
            .call_tool("ask".to_owned(), json!({}), None)
            .await
            .expect_err("MRTR input_required must be denied fail-closed");
        assert!(matches!(mrtr, GuardError::Protocol(_)));

        client.shutdown().await.expect("shutdown");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn timeout_emits_cancelled_notification_and_drops_late_response() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            let discover = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": discover["id"], "result": { "resultType": "complete" } }),
            )
            .await;

            let slow_req = read_json_line(&mut server_r).await.unwrap();
            let slow_id = slow_req["id"].clone();

            // Expect `notifications/cancelled` for `slow_id`.
            let cancel = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(cancel["method"], "notifications/cancelled");
            assert_eq!(cancel["params"]["requestId"], slow_id);

            // Emit late response for `slow_id` (must be suppressed), then serve a fresh request.
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": slow_id, "result": { "late": true } }),
            )
            .await;

            let next_req = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": next_req["id"], "result": { "fresh": true } }),
            )
            .await;
        });

        let mut cfg = UpstreamStdioConfig::new("slow", "mock");
        cfg.request_timeout_ms = 60;
        let client = UpstreamStdioClient::from_io(cfg, client_r, client_w)
            .await
            .expect("connect");

        let timed_out = client
            .call_tool("hang".to_owned(), json!({}), None)
            .await
            .expect_err("slow call should time out");
        assert!(timed_out.to_string().contains("timed out"));

        let fresh = client
            .call_tool("ping_tool".to_owned(), json!({}), None)
            .await
            .expect("subsequent call succeeds after late frame drop");
        assert_eq!(fresh["fresh"], true);

        client.shutdown().await.expect("shutdown");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unexpected_eof_fails_all_in_flight_waiters_immediately() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            let discover = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": discover["id"], "result": { "resultType": "complete" } }),
            )
            .await;

            let _req1 = read_json_line(&mut server_r).await.unwrap();
            let _req2 = read_json_line(&mut server_r).await.unwrap();
            // Simulate sudden child crash by dropping stdout writer immediately.
            drop(server_w);
        });

        let mut cfg = UpstreamStdioConfig::new("crash", "mock");
        cfg.request_timeout_ms = 10_000;
        let client = Arc::new(
            UpstreamStdioClient::from_io(cfg, client_r, client_w)
                .await
                .expect("connect"),
        );

        let c1 = Arc::clone(&client);
        let c2 = Arc::clone(&client);
        let (r1, r2) = timeout(Duration::from_secs(2), async {
            tokio::join!(
                c1.call_tool("a".to_owned(), json!({}), None),
                c2.call_tool("b".to_owned(), json!({}), None),
            )
        })
        .await
        .expect("EOF should wake waiters immediately without hitting 10s timeout");

        assert!(matches!(r1, Err(GuardError::Protocol(_))));
        assert!(matches!(r2, Err(GuardError::Protocol(_))));
        server.await.unwrap();
    }

    #[test]
    fn env_policy_scrubbed_allowlist_strips_ambient_secrets() {
        let mut host = BTreeMap::new();
        host.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
        host.insert("HOME".to_owned(), "/home/alice".to_owned());
        host.insert(
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            "super-secret".to_owned(),
        );
        host.insert("OPENAI_API_KEY".to_owned(), "sk-live-secret".to_owned());
        host.insert("ALLOWED_TOKEN".to_owned(), "scoped-val".to_owned());

        let mut pass_through = BTreeSet::new();
        pass_through.insert("ALLOWED_TOKEN".to_owned());
        let mut explicit = BTreeMap::new();
        explicit.insert("MCP_MODE".to_owned(), "guarded".to_owned());

        let policy = EnvPolicy::ScrubbedAllowlist {
            pass_through_keys: pass_through,
            explicit_env: explicit,
        };
        let resolved = policy.resolve_env_from_host(&host);

        assert_eq!(
            resolved.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin")
        );
        assert_eq!(
            resolved.get("HOME").map(String::as_str),
            Some("/home/alice")
        );
        assert_eq!(
            resolved.get("ALLOWED_TOKEN").map(String::as_str),
            Some("scoped-val")
        );
        assert_eq!(
            resolved.get("MCP_MODE").map(String::as_str),
            Some("guarded")
        );
        assert!(!resolved.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!resolved.contains_key("OPENAI_API_KEY"));
    }

    #[tokio::test]
    async fn rejects_batch_arrays_null_ids_oversized_lines_and_stateless_reverse_calls() {
        let (client_r, client_w, mut server_r, mut server_w) = make_duplex_pair();

        let server = tokio::spawn(async move {
            // Modern -32022 response on `server/discover` still locks Stateless2026_07_28.
            let discover = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": discover["id"],
                    "error": { "code": -32022, "message": "UnsupportedProtocolVersion" }
                }),
            )
            .await;

            // Unexpected server->client request on stateless stdout must get -32601 error.
            write_line(
                &mut server_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "roots/list"
                }),
            )
            .await;
            let deny = read_json_line(&mut server_r).await.unwrap();
            assert_eq!(deny["id"], 99);
            assert_eq!(deny["error"]["code"], -32601);

            // Batch array sent in response to a call must fail pending waiter immediately.
            let _call1 = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!([{ "jsonrpc": "2.0", "id": 2, "result": {} }]),
            )
            .await;

            // Null id sent in response to a call must fail pending waiter immediately.
            let _call2 = read_json_line(&mut server_r).await.unwrap();
            write_line(
                &mut server_w,
                &json!({ "jsonrpc": "2.0", "id": null, "result": {} }),
            )
            .await;

            // Oversized line exceeding max_line_bytes must fail pending waiter and close reader.
            let _call3 = read_json_line(&mut server_r).await.unwrap();
            let oversized = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":\"{}\"}}\n",
                "x".repeat(700)
            );
            server_w.write_all(oversized.as_bytes()).await.unwrap();
            server_w.flush().await.unwrap();
        });

        let mut cfg = UpstreamStdioConfig::new("strict", "mock");
        cfg.max_line_bytes = 512;
        let client = UpstreamStdioClient::from_io(cfg, client_r, client_w)
            .await
            .expect("connect");
        assert_eq!(client.protocol_era(), ProtocolEra::Stateless2026_07_28);

        let err_batch = client
            .call_tool("t1".to_owned(), json!({}), None)
            .await
            .expect_err("batch array must be rejected");
        assert!(err_batch.to_string().contains("batch"));

        let err_null = client
            .call_tool("t2".to_owned(), json!({}), None)
            .await
            .expect_err("null id must be rejected");
        assert!(err_null.to_string().contains("null"));

        let err_oversized = client
            .call_tool("t3".to_owned(), json!({}), None)
            .await
            .expect_err("oversized line must be rejected");
        assert!(err_oversized.to_string().contains("max_line_bytes"));

        client.shutdown().await.expect("shutdown");
        server.await.unwrap();
    }
}
