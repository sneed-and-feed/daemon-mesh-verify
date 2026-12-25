//! Dual-era Streamable HTTP (MCP `2025-11-25` stateful + `2026-07-28` stateless)
//! server and upstream client for `mesh-guard`.
//!
//! Security & protocol invariants enforced:
//! - **Loopback-by-default binding:** Refuses binding any non-loopback `SocketAddr`
//!   unless `allow_non_loopback_bind == true` is explicitly opted in.
//! - **Strict `Origin` validation (DNS-rebinding defense, Invariant I2):** Absent
//!   `Origin` is permitted for non-browser MCP clients; present `Origin` must parse
//!   as `http(s)://host[:port]` with no path/query/userinfo and `host` in
//!   `{localhost, 127.0.0.1, [::1]}` (or explicit `allowed_origins`), otherwise
//!   immediately returns HTTP `403 Forbidden`.
//! - **Constant-time Bearer authentication:** Verified via `subtle::ConstantTimeEq`
//!   returning HTTP `401 Unauthorized` on mismatch.
//! - **Modern `2026-07-28` Header–Body Equivalence (SEP-2243):** Validates and emits
//!   `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and `Mcp-Param-<Name>` (RFC 9110
//!   visible ASCII or `=?base64?{b64}?=` sentinel), failing closed with HTTP `400` and
//!   JSON-RPC `-32020` (`HeaderMismatch`) on any divergence or malformed encoding.
//! - **Strict HTTP/1.1 & JSON-RPC hygiene:** Enforces `Content-Type: application/json`
//!   (optional `; charset=utf-8`), rejects compressed `Content-Encoding`, conflicting
//!   framing headers, oversized headers/bodies, JSON-RPC batch arrays, and `null` IDs;
//!   always emits `Cache-Control: private, no-store` and `X-Content-Type-Options: nosniff`
//!   (plus `X-Accel-Buffering: no` for `text/event-stream`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sim_core::blake3_cid;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::warn;

use crate::GuardError;
use crate::descriptor_pin::ToolDescriptor;
use crate::monitor::{BoxFuture, ProtocolEra, UpstreamBackend};

/// Default Streamable HTTP MCP endpoint path.
pub const DEFAULT_HTTP_ENDPOINT_PATH: &str = "/mcp";

/// Default maximum accepted HTTP request body size (256 KiB).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 256 * 1024;

/// Default maximum accepted HTTP request/response header section size (16 KiB).
pub const DEFAULT_MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum accepted upstream HTTP response body size (4 MiB).
pub const DEFAULT_MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default HTTP I/O timeout in milliseconds.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;

/// Maximum number of HTTP headers parsed per message via `httparse`.
pub const MAX_HTTP_HEADERS: usize = 64;

/// JSON-RPC 2.0 error code for SEP-2243 `HeaderMismatch` (`2026-07-28`).
pub const JSONRPC_ERR_HEADER_MISMATCH: i64 = -32020;

/// JSON-RPC 2.0 error code for `MissingRequiredClientCapability` (`2026-07-28`).
pub const JSONRPC_ERR_MISSING_CAPABILITY: i64 = -32021;

/// JSON-RPC 2.0 error code for `UnsupportedProtocolVersion` (`2026-07-28`).
pub const JSONRPC_ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const HEADER_PREFIX_MCP_PARAM: &str = "mcp-param-";
const META_PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const BASE64_SENTINEL_PREFIX: &str = "=?base64?";
const BASE64_SENTINEL_SUFFIX: &str = "?=";
const DOMAIN_HTTP_SESSION_ID: &[u8] = b"daemon-mesh/v1/mcp-http-session-id";

// ---------------------------------------------------------------------------
// 1. HTTP Security & Binding Configuration
// ---------------------------------------------------------------------------

/// Security, origin-confinement, framing, and protocol-era policy for the
/// Streamable HTTP MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpSecurityConfig {
    /// Refuse binding any non-loopback `SocketAddr` unless explicitly opted in.
    #[serde(default)]
    pub allow_non_loopback_bind: bool,
    /// Optional shared bearer token verified in constant time via `subtle::ConstantTimeEq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    /// Optional extra allowed `Origin` values beyond loopback (`localhost`, `127.0.0.1`, `[::1]`).
    #[serde(default)]
    pub allowed_origins: BTreeSet<String>,
    /// Maximum accepted HTTP request body length in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum accepted HTTP request header section length in bytes.
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Single Streamable HTTP endpoint path (default `"/mcp"`).
    #[serde(default = "default_endpoint_path")]
    pub endpoint_path: String,
    /// When `true`, enforce pure `2026-07-28` stateless mode (return `405` on
    /// `GET`/`DELETE` and reject `Mcp-Session-Id`).
    #[serde(default)]
    pub stateless_only_2026: bool,
}

const fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_HTTP_BODY_BYTES
}

const fn default_max_header_bytes() -> usize {
    DEFAULT_MAX_HTTP_HEADER_BYTES
}

fn default_endpoint_path() -> String {
    DEFAULT_HTTP_ENDPOINT_PATH.to_owned()
}

impl Default for HttpSecurityConfig {
    fn default() -> Self {
        Self {
            allow_non_loopback_bind: false,
            bearer_token: None,
            allowed_origins: BTreeSet::new(),
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            max_header_bytes: DEFAULT_MAX_HTTP_HEADER_BYTES,
            endpoint_path: DEFAULT_HTTP_ENDPOINT_PATH.to_owned(),
            stateless_only_2026: false,
        }
    }
}

impl HttpSecurityConfig {
    /// Enforce loopback-only binding unless `allow_non_loopback_bind == true`.
    pub fn validate_bind_addr(&self, addr: SocketAddr) -> Result<(), GuardError> {
        if !self.allow_non_loopback_bind && !addr.ip().is_loopback() {
            return Err(GuardError::Protocol(format!(
                "refusing to bind Streamable HTTP MCP server to non-loopback address {addr} without allow_non_loopback_bind=true"
            )));
        }
        Ok(())
    }

    /// Strict `Origin` validation for DNS-rebinding defense (Invariant I2).
    ///
    /// - Absent `Origin` -> `true` (permitted for non-browser MCP clients).
    /// - Present `Origin` -> must parse cleanly as `http(s)://host[:port]` with no
    ///   path, query, fragment, userinfo, whitespace, or control characters, and
    ///   `host` must be loopback (`localhost`, `127.0.0.1`, `[::1]`) or the exact
    ///   origin must appear in `self.allowed_origins`.
    #[must_use]
    pub fn validate_origin(&self, origin: Option<&str>) -> bool {
        let Some(raw) = origin else {
            return true;
        };
        let Some(parsed_host) = parse_strict_origin_host(raw) else {
            return false;
        };
        if is_loopback_origin_host(&parsed_host) {
            return true;
        }
        self.allowed_origins.contains(raw)
    }

    /// Verify optional `Authorization: Bearer <token>` in constant time using
    /// `subtle::ConstantTimeEq`.
    #[must_use]
    pub fn verify_bearer_auth(&self, auth_header: Option<&str>) -> bool {
        let Some(ref expected) = self.bearer_token else {
            return true;
        };
        let Some(raw) = auth_header else {
            return false;
        };
        if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
            return false;
        }
        let presented = &raw[7..];
        bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
    }
}

/// Top-level configuration for [`bind_mcp_http_listener`], [`serve_mcp_http`],
/// and [`serve_mcp_http_once`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpServerConfig {
    pub bind_addr: SocketAddr,
    #[serde(default)]
    pub security: HttpSecurityConfig,
    #[serde(default = "default_http_timeout_ms")]
    pub read_timeout_ms: u64,
}

const fn default_http_timeout_ms() -> u64 {
    DEFAULT_HTTP_TIMEOUT_MS
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            security: HttpSecurityConfig::default(),
            read_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
        }
    }
}

/// Configuration for [`UpstreamHttpClient`] connecting to a Streamable HTTP MCP upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpstreamConfig {
    pub server_id: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_endpoint_path")]
    pub endpoint_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_era: Option<ProtocolEra>,
    #[serde(default = "default_http_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default)]
    pub reverse_call_policy: crate::upstream_stdio::ReverseCallPolicy,
}

const fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_HTTP_RESPONSE_BYTES
}

impl HttpUpstreamConfig {
    /// Construct a loopback upstream config targeting `addr` and `endpoint_path`.
    #[must_use]
    pub fn from_loopback(
        server_id: impl Into<String>,
        addr: SocketAddr,
        endpoint_path: impl Into<String>,
    ) -> Self {
        Self {
            server_id: server_id.into(),
            host: addr.ip().to_string(),
            port: addr.port(),
            endpoint_path: endpoint_path.into(),
            bearer_token: None,
            preferred_era: None,
            request_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            max_header_bytes: DEFAULT_MAX_HTTP_HEADER_BYTES,
            reverse_call_policy: crate::upstream_stdio::ReverseCallPolicy::DenyAll,
        }
    }
}

/// Strictly parse an HTTP `Origin` header (`scheme://host[:port]`) returning
/// the lowercased host token on success, or `None` if malformed.
fn parse_strict_origin_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme, authority) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return None;
    }

    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            validate_origin_port(port_str)?;
        }
        return Some(host.to_ascii_lowercase());
    }

    let (host, opt_port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(':') {
        return None;
    }
    if let Some(port_str) = opt_port {
        validate_origin_port(port_str)?;
    }
    Some(host.to_ascii_lowercase())
}

fn validate_origin_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn is_loopback_origin_host(lower_host: &str) -> bool {
    matches!(lower_host, "localhost" | "127.0.0.1" | "[::1]")
}

// ---------------------------------------------------------------------------
// 2. Modern `2026-07-28` Header–Body Equivalence Invariant (SEP-2243)
// ---------------------------------------------------------------------------

/// Structured error returned by [`validate_http_header_equivalence`] on any
/// SEP-2243 header–body divergence or malformed encoding (maps to HTTP `400` + `-32020`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HeaderEquivalenceError {
    #[error("duplicate mirrored HTTP header '{header}'")]
    DuplicateHeader { header: String },
    #[error("MCP-Protocol-Version mismatch: header '{header_value}' != body _meta '{body_value}'")]
    ProtocolVersionMismatch {
        header_value: String,
        body_value: String,
    },
    #[error("Mcp-Method mismatch: header '{header_value}' != body method '{body_value}'")]
    MethodMismatch {
        header_value: String,
        body_value: String,
    },
    #[error("Mcp-Name mismatch: header '{header_value}' != body target '{body_value}'")]
    NameMismatch {
        header_value: String,
        body_value: String,
    },
    #[error("Mcp-Param header '{header}' has invalid syntax or unexpected method")]
    MalformedParamHeader { header: String },
    #[error("header '{header}' has malformed base64 sentinel or non-ASCII characters: {detail}")]
    MalformedHeaderValue { header: String, detail: String },
    #[error("Mcp-Param '{param}' targets a non-primitive or missing argument")]
    NonPrimitiveParam { param: String },
    #[error("Mcp-Param '{param}' mismatch: header '{header_value}' != body '{body_value}'")]
    ParamMismatch {
        param: String,
        header_value: String,
        body_value: String,
    },
}

/// Encode a UTF-8 header value for SEP-2243 mirrored headers (`Mcp-Name`, `Mcp-Param-*`):
/// uses raw RFC 9110 visible ASCII (`0x21..=0x7E`) when unambiguous and not starting with `=?`,
/// otherwise wraps in `=?base64?{STANDARD_B64}?=`.
#[must_use]
pub fn encode_mcp_header_value(raw: &str) -> String {
    let is_safe_vchar = !raw.is_empty()
        && !raw.starts_with("=?")
        && raw.bytes().all(|b| (0x21..=0x7E).contains(&b));
    if is_safe_vchar {
        raw.to_owned()
    } else {
        let b64 = BASE64_STANDARD.encode(raw.as_bytes());
        format!("{BASE64_SENTINEL_PREFIX}{b64}{BASE64_SENTINEL_SUFFIX}")
    }
}

/// Decode a SEP-2243 mirrored header value (`RFC 9110 visible ASCII` or `=?base64?{b64}?=`).
pub fn decode_mcp_header_value(
    header_name: &str,
    raw: &str,
) -> Result<String, HeaderEquivalenceError> {
    if raw.starts_with(BASE64_SENTINEL_PREFIX) {
        let Some(inner) = raw
            .strip_prefix(BASE64_SENTINEL_PREFIX)
            .and_then(|s| s.strip_suffix(BASE64_SENTINEL_SUFFIX))
        else {
            return Err(HeaderEquivalenceError::MalformedHeaderValue {
                header: header_name.to_owned(),
                detail: "unterminated base64 sentinel".to_owned(),
            });
        };
        let bytes = BASE64_STANDARD.decode(inner.as_bytes()).map_err(|err| {
            HeaderEquivalenceError::MalformedHeaderValue {
                header: header_name.to_owned(),
                detail: format!("invalid base64 payload: {err}"),
            }
        })?;
        return String::from_utf8(bytes).map_err(|err| {
            HeaderEquivalenceError::MalformedHeaderValue {
                header: header_name.to_owned(),
                detail: format!("decoded base64 is not valid UTF-8: {err}"),
            }
        });
    }

    if raw.starts_with("=?") {
        return Err(HeaderEquivalenceError::MalformedHeaderValue {
            header: header_name.to_owned(),
            detail: "unsupported or malformed encoded-word prefix".to_owned(),
        });
    }

    if !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(HeaderEquivalenceError::MalformedHeaderValue {
            header: header_name.to_owned(),
            detail: "contains non-printable or non-ASCII byte without base64 sentinel".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn json_primitive_to_header_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else {
                n.as_u64().map(|u| u.to_string())
            }
        }
        _ => None,
    }
}

/// Validate modern `2026-07-28` SEP-2243 HTTP header–body equivalence invariants.
///
/// Checks:
/// - `MCP-Protocol-Version` against `_meta["io.modelcontextprotocol/protocolVersion"]`
/// - `Mcp-Method` against JSON-RPC `method`
/// - `Mcp-Name` against `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`)
/// - `Mcp-Param-<Name>` against top-level primitive (`string`/`integer`/`boolean`) entries in
///   `params.arguments` for `tools/call`.
pub fn validate_http_header_equivalence(
    headers: &BTreeMap<String, String>,
    body: &Value,
) -> Result<(), HeaderEquivalenceError> {
    let mut lower_headers: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    let mut param_headers: Vec<(&str, &str)> = Vec::new();

    for (name, val) in headers {
        let lower = name.to_ascii_lowercase();
        if lower_headers
            .insert(lower.clone(), (name.as_str(), val.as_str()))
            .is_some()
        {
            return Err(HeaderEquivalenceError::DuplicateHeader {
                header: name.clone(),
            });
        }
        if lower.starts_with(HEADER_PREFIX_MCP_PARAM) {
            param_headers.push((name.as_str(), val.as_str()));
        }
    }

    // 1. MCP-Protocol-Version vs `_meta["io.modelcontextprotocol/protocolVersion"]`.
    if let Some((_, hdr_ver)) = lower_headers.get("mcp-protocol-version") {
        let meta_ver_val = body
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get(META_PROTOCOL_VERSION_KEY))
            .or_else(|| {
                body.get("_meta")
                    .and_then(|m| m.get(META_PROTOCOL_VERSION_KEY))
            });
        if let Some(ver_val) = meta_ver_val {
            let Some(body_ver) = ver_val.as_str() else {
                return Err(HeaderEquivalenceError::ProtocolVersionMismatch {
                    header_value: (*hdr_ver).to_owned(),
                    body_value: ver_val.to_string(),
                });
            };
            if *hdr_ver != body_ver {
                return Err(HeaderEquivalenceError::ProtocolVersionMismatch {
                    header_value: (*hdr_ver).to_owned(),
                    body_value: body_ver.to_owned(),
                });
            }
        }
    }

    let body_method = body.get("method").and_then(Value::as_str);

    // 2. Mcp-Method vs JSON-RPC `method`.
    if let Some((_, hdr_method)) = lower_headers.get("mcp-method") {
        match body_method {
            Some(m) if m == *hdr_method => {}
            other => {
                return Err(HeaderEquivalenceError::MethodMismatch {
                    header_value: (*hdr_method).to_owned(),
                    body_value: other.unwrap_or("<missing>").to_owned(),
                });
            }
        }
    }

    // 3. Mcp-Name vs `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`).
    if let Some((orig_name, hdr_name_raw)) = lower_headers.get("mcp-name") {
        let hdr_name = decode_mcp_header_value(orig_name, hdr_name_raw)?;
        let expected_target = match body_method {
            Some("tools/call" | "prompts/get") => body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str),
            Some("resources/read") => body
                .get("params")
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str),
            _ => None,
        };
        match expected_target {
            Some(target) if target == hdr_name => {}
            other => {
                return Err(HeaderEquivalenceError::NameMismatch {
                    header_value: hdr_name,
                    body_value: other.unwrap_or("<missing>").to_owned(),
                });
            }
        }
    }

    // 4. Mcp-Param-<Name> vs top-level primitive arguments on `tools/call`.
    if !param_headers.is_empty() {
        if body_method != Some("tools/call") {
            return Err(HeaderEquivalenceError::MalformedParamHeader {
                header: param_headers[0].0.to_owned(),
            });
        }
        let Some(args_obj) = body
            .get("params")
            .and_then(|p| p.get("arguments"))
            .and_then(Value::as_object)
        else {
            return Err(HeaderEquivalenceError::NonPrimitiveParam {
                param: param_headers[0].0.to_owned(),
            });
        };

        for (orig_header, raw_val) in param_headers {
            let param_name = &orig_header[HEADER_PREFIX_MCP_PARAM.len()..];
            if param_name.is_empty() {
                return Err(HeaderEquivalenceError::MalformedParamHeader {
                    header: orig_header.to_owned(),
                });
            }
            let decoded_val = decode_mcp_header_value(orig_header, raw_val)?;

            // Resolve exact key first; if absent (e.g. HTTP proxy lowercased header names),
            // require a unique case-insensitive match in `params.arguments`.
            let arg_val = if let Some(v) = args_obj.get(param_name) {
                v
            } else {
                let mut matches = args_obj
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(param_name));
                let Some((_, first)) = matches.next() else {
                    return Err(HeaderEquivalenceError::NonPrimitiveParam {
                        param: param_name.to_owned(),
                    });
                };
                if matches.next().is_some() {
                    return Err(HeaderEquivalenceError::MalformedParamHeader {
                        header: orig_header.to_owned(),
                    });
                }
                first
            };

            let Some(expected_str) = json_primitive_to_header_string(arg_val) else {
                return Err(HeaderEquivalenceError::NonPrimitiveParam {
                    param: param_name.to_owned(),
                });
            };
            if decoded_val != expected_str {
                return Err(HeaderEquivalenceError::ParamMismatch {
                    param: param_name.to_owned(),
                    header_value: decoded_val,
                    body_value: expected_str,
                });
            }
        }
    }

    Ok(())
}

/// Generate mirrored SEP-2243 HTTP headers for a JSON-RPC request in `era`.
#[must_use]
pub fn encode_mirrored_headers(era: ProtocolEra, body: &Value) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    match era {
        ProtocolEra::Legacy2024_11_05 => return headers,
        ProtocolEra::Stateful2025_11_25 => {
            headers.insert(
                "MCP-Protocol-Version".to_owned(),
                era.as_version_str().to_owned(),
            );
            return headers;
        }
        ProtocolEra::Stateless2026_07_28 => {
            headers.insert(
                "MCP-Protocol-Version".to_owned(),
                era.as_version_str().to_owned(),
            );
        }
    }

    let Some(method) = body.get("method").and_then(Value::as_str) else {
        return headers;
    };
    headers.insert("Mcp-Method".to_owned(), method.to_owned());

    match method {
        "tools/call" => {
            if let Some(name) = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            {
                headers.insert("Mcp-Name".to_owned(), encode_mcp_header_value(name));
            }
            if let Some(args) = body
                .get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(Value::as_object)
            {
                for (key, val) in args {
                    if is_valid_http_token(key)
                        && let Some(prim) = json_primitive_to_header_string(val)
                    {
                        headers.insert(format!("Mcp-Param-{key}"), encode_mcp_header_value(&prim));
                    }
                }
            }
        }
        "resources/read" => {
            if let Some(uri) = body
                .get("params")
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
            {
                headers.insert("Mcp-Name".to_owned(), encode_mcp_header_value(uri));
            }
        }
        "prompts/get" => {
            if let Some(name) = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            {
                headers.insert("Mcp-Name".to_owned(), encode_mcp_header_value(name));
            }
        }
        _ => {}
    }

    headers
}

// ---------------------------------------------------------------------------
// 3. Pure HTTP/1.1 Chunked & SSE (`text/event-stream`) Parsers
// ---------------------------------------------------------------------------

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body buffer with a strict
/// maximum decoded output size cap (`max_bytes`).
pub fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, GuardError> {
    let mut out = Vec::new();
    let mut pos: usize = 0;

    loop {
        let line_end = find_crlf(raw, pos).ok_or_else(|| {
            GuardError::Protocol("malformed chunked HTTP body: missing chunk-size CRLF".to_owned())
        })?;
        let size_line = std::str::from_utf8(&raw[pos..line_end]).map_err(|_| {
            GuardError::Protocol("malformed chunked HTTP body: non-UTF-8 chunk size".to_owned())
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GuardError::Protocol(format!(
                "malformed chunked HTTP body: invalid chunk size '{hex_part}'"
            )));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            GuardError::Protocol("malformed chunked HTTP body: chunk size overflow".to_owned())
        })?;
        pos = line_end + 2;

        if chunk_len == 0 {
            // Consume optional trailer lines terminated by an empty CRLF line.
            while pos < raw.len() {
                if raw[pos..].starts_with(b"\r\n") {
                    return Ok(out);
                }
                let next_crlf = find_crlf(raw, pos).ok_or_else(|| {
                    GuardError::Protocol(
                        "malformed chunked HTTP body: unterminated trailer".to_owned(),
                    )
                })?;
                pos = next_crlf + 2;
            }
            return Ok(out);
        }

        let new_len = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| GuardError::Protocol("chunked HTTP body size overflow".to_owned()))?;
        if new_len > max_bytes {
            return Err(GuardError::Protocol(format!(
                "chunked HTTP body exceeds limit ({max_bytes} bytes)"
            )));
        }
        let data_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| GuardError::Protocol("chunked HTTP body offset overflow".to_owned()))?;
        if data_end + 2 > raw.len() {
            return Err(GuardError::Protocol(
                "truncated chunked HTTP body payload".to_owned(),
            ));
        }
        out.extend_from_slice(&raw[pos..data_end]);
        if &raw[data_end..data_end + 2] != b"\r\n" {
            return Err(GuardError::Protocol(
                "malformed chunked HTTP body: missing CRLF after chunk payload".to_owned(),
            ));
        }
        pos = data_end + 2;
    }
}

/// Parse one or more JSON-RPC messages from a `text/event-stream` (SSE) payload.
///
/// Follows the WHATWG SSE framing rules: ignores `:` keep-alive comment lines,
/// accumulates multi-line `data:` blocks per event, and parses each dispatched
/// event's data payload as JSON.
pub fn parse_sse_jsonrpc_events(raw: &[u8]) -> Result<Vec<Value>, GuardError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        GuardError::Protocol("SSE text/event-stream payload is not valid UTF-8".to_owned())
    })?;

    let mut events = Vec::new();
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                data_lines.clear();
                let val: Value = serde_json::from_str(&joined)?;
                events.push(val);
            }
            continue;
        }
        if line.starts_with(':') {
            // SSE keep-alive / comment line: ignore per spec.
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value);
        }
    }

    if !data_lines.is_empty() {
        let joined = data_lines.join("\n");
        let val: Value = serde_json::from_str(&joined)?;
        events.push(val);
    }

    Ok(events)
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    if start >= buf.len() {
        return None;
    }
    buf[start..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|rel| start + rel)
}

// ---------------------------------------------------------------------------
// 4. Streamable HTTP Server (`serve_mcp_http`, `serve_mcp_http_once`)
// ---------------------------------------------------------------------------

/// Async JSON-RPC handler invoked by the Streamable HTTP server on validated
/// `POST` requests.
///
/// Returning `None` indicates an accepted JSON-RPC notification (responded with
/// HTTP `202 Accepted` and an empty body).
pub trait HttpJsonRpcHandler: Send + Sync {
    /// Handle a validated single JSON-RPC 2.0 object and return an optional JSON-RPC response.
    fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>>;
}

/// Thread-safe registry of active legacy `2025-11-25` `Mcp-Session-Id` sessions.
#[derive(Debug, Default)]
pub struct HttpSessionStore {
    sessions: Mutex<BTreeSet<String>>,
    counter: AtomicU64,
}

impl HttpSessionStore {
    /// Construct an empty [`HttpSessionStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint and register a new legacy `Mcp-Session-Id`.
    pub fn create_session(&self) -> Result<String, GuardError> {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let mut seed = Vec::with_capacity(28);
        seed.extend_from_slice(&std::process::id().to_be_bytes());
        seed.extend_from_slice(&seq.to_be_bytes());
        seed.extend_from_slice(&now_nanos.to_be_bytes());
        let sid = blake3_cid(DOMAIN_HTTP_SESSION_ID, &seed).to_hex();
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| GuardError::Protocol("HTTP session store lock poisoned".to_owned()))?;
        guard.insert(sid.clone());
        Ok(sid)
    }

    /// Return `true` iff `session_id` is currently active.
    #[must_use]
    pub fn contains(&self, session_id: &str) -> bool {
        match self.sessions.lock() {
            Ok(guard) => guard.contains(session_id),
            Err(_) => false,
        }
    }

    /// Terminate `session_id`; returns `true` iff it existed.
    pub fn remove(&self, session_id: &str) -> bool {
        match self.sessions.lock() {
            Ok(mut guard) => guard.remove(session_id),
            Err(_) => false,
        }
    }

    /// Number of active legacy sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.sessions.lock() {
            Ok(guard) => guard.len(),
            Err(_) => 0,
        }
    }

    /// Returns `true` if no legacy sessions are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Bind a [`TcpListener`] for Streamable HTTP MCP after enforcing
/// [`HttpSecurityConfig::validate_bind_addr`] (loopback-only unless opted in).
pub async fn bind_mcp_http_listener(config: &HttpServerConfig) -> Result<TcpListener, GuardError> {
    config.security.validate_bind_addr(config.bind_addr)?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    Ok(listener)
}

/// Serve Streamable HTTP MCP connections indefinitely on `listener`.
pub async fn serve_mcp_http<H: HttpJsonRpcHandler + 'static>(
    listener: TcpListener,
    handler: Arc<H>,
    config: HttpServerConfig,
) -> Result<(), GuardError> {
    config.security.validate_bind_addr(listener.local_addr()?)?;
    let config = Arc::new(config);
    let sessions = Arc::new(HttpSessionStore::new());
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let h = Arc::clone(&handler);
        let cfg = Arc::clone(&config);
        let sess = Arc::clone(&sessions);
        tokio::spawn(async move {
            if let Err(err) = handle_http_connection(stream, h, cfg, sess).await {
                warn!(%peer_addr, error = %err, "Streamable HTTP MCP connection ended with error");
            }
        });
    }
}

/// Accept and handle a single Streamable HTTP MCP connection (handy for loopback tests).
pub async fn serve_mcp_http_once<H: HttpJsonRpcHandler + 'static>(
    listener: TcpListener,
    handler: Arc<H>,
    config: HttpServerConfig,
) -> Result<(), GuardError> {
    config.security.validate_bind_addr(listener.local_addr()?)?;
    let (stream, _peer) = listener.accept().await?;
    handle_http_connection(
        stream,
        handler,
        Arc::new(config),
        Arc::new(HttpSessionStore::new()),
    )
    .await
}

/// Handle a single accepted Streamable HTTP connection using `handler`, `config`, and `sessions`.
pub async fn handle_http_connection<H: HttpJsonRpcHandler + 'static>(
    mut stream: TcpStream,
    handler: Arc<H>,
    config: Arc<HttpServerConfig>,
    sessions: Arc<HttpSessionStore>,
) -> Result<(), GuardError> {
    let io_timeout = Duration::from_millis(config.read_timeout_ms.max(1));
    let parsed_req =
        match timeout(io_timeout, read_http_request(&mut stream, &config.security)).await {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(http_err)) => {
                write_http_error_response(&mut stream, &http_err).await?;
                return Ok(());
            }
            Err(_) => {
                write_http_plain_response(&mut stream, 408, "Request Timeout", b"request timeout")
                    .await?;
                return Ok(());
            }
        };

    // 1. Validate path matches configured endpoint.
    let path_only = parsed_req
        .path
        .split_once('?')
        .map_or(parsed_req.path.as_str(), |(p, _)| p);
    if path_only != config.security.endpoint_path {
        write_http_plain_response(&mut stream, 404, "Not Found", b"not found").await?;
        return Ok(());
    }

    // 2. DNS-rebinding Origin validation (Invariant I2) -> HTTP 403 Forbidden.
    let origin = parsed_req.lower_headers.get("origin").map(String::as_str);
    if !config.security.validate_origin(origin) {
        write_http_plain_response(&mut stream, 403, "Forbidden", b"forbidden origin").await?;
        return Ok(());
    }

    // 3. Constant-time Bearer authentication -> HTTP 401 Unauthorized.
    let auth = parsed_req
        .lower_headers
        .get("authorization")
        .map(String::as_str);
    if !config.security.verify_bearer_auth(auth) {
        let extra = [("WWW-Authenticate", "Bearer")];
        write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            "text/plain; charset=utf-8",
            &extra,
            b"unauthorized",
        )
        .await?;
        return Ok(());
    }

    // 4. Method routing.
    match parsed_req.method.as_str() {
        "POST" => {
            handle_http_post(
                &mut stream,
                parsed_req,
                handler,
                &config.security,
                &sessions,
            )
            .await?;
        }
        "DELETE" => {
            if config.security.stateless_only_2026 {
                let extra = [("Allow", "POST")];
                write_http_response(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    "text/plain; charset=utf-8",
                    &extra,
                    b"method not allowed in stateless 2026-07-28 mode",
                )
                .await?;
                return Ok(());
            }
            let Some(sid) = parsed_req.lower_headers.get("mcp-session-id") else {
                write_http_plain_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    b"missing Mcp-Session-Id header",
                )
                .await?;
                return Ok(());
            };
            if sessions.remove(sid) {
                write_http_response(&mut stream, 204, "No Content", "", &[], b"").await?;
            } else {
                write_http_plain_response(&mut stream, 404, "Not Found", b"unknown session")
                    .await?;
            }
        }
        _ => {
            let allow = if config.security.stateless_only_2026 {
                "POST"
            } else {
                "POST, DELETE"
            };
            let extra = [("Allow", allow)];
            write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "text/plain; charset=utf-8",
                &extra,
                b"method not allowed",
            )
            .await?;
        }
    }

    Ok(())
}

async fn handle_http_post<H: HttpJsonRpcHandler + 'static>(
    stream: &mut TcpStream,
    req: ParsedHttpRequest,
    handler: Arc<H>,
    security: &HttpSecurityConfig,
    sessions: &HttpSessionStore,
) -> Result<(), GuardError> {
    // Reject compressed Content-Encoding.
    if let Some(ce) = req.lower_headers.get("content-encoding") {
        let trimmed = ce.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
            write_http_plain_response(
                stream,
                415,
                "Unsupported Media Type",
                b"compressed Content-Encoding is forbidden",
            )
            .await?;
            return Ok(());
        }
    }

    // Require Content-Type: application/json (with optional `; charset=utf-8`).
    let Some(ct) = req.lower_headers.get("content-type") else {
        write_http_plain_response(
            stream,
            415,
            "Unsupported Media Type",
            b"Content-Type: application/json is required",
        )
        .await?;
        return Ok(());
    };
    if !is_valid_json_content_type(ct) {
        write_http_plain_response(
            stream,
            415,
            "Unsupported Media Type",
            b"Content-Type must be application/json (optional charset=utf-8)",
        )
        .await?;
        return Ok(());
    }

    // Reject Mcp-Session-Id in pure stateless 2026-07-28 mode.
    let session_hdr = req.lower_headers.get("mcp-session-id").cloned();
    if security.stateless_only_2026 && session_hdr.is_some() {
        let err_body = jsonrpc_error_value(
            Value::Null,
            JSONRPC_ERR_HEADER_MISMATCH,
            "HeaderMismatch: Mcp-Session-Id is forbidden in stateless 2026-07-28 mode",
        );
        write_http_json_response(stream, 400, "Bad Request", &[], &err_body).await?;
        return Ok(());
    }

    // Parse JSON-RPC body strictly.
    let body: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            let err_body = jsonrpc_error_value(Value::Null, -32700, &format!("Parse error: {err}"));
            write_http_json_response(stream, 400, "Bad Request", &[], &err_body).await?;
            return Ok(());
        }
    };

    let Some(obj) = body.as_object() else {
        let err_body = jsonrpc_error_value(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC batch arrays and non-object payloads are forbidden",
        );
        write_http_json_response(stream, 400, "Bad Request", &[], &err_body).await?;
        return Ok(());
    };

    if let Some(id_val) = obj.get("id")
        && (id_val.is_null() || (!id_val.is_string() && !id_val.is_number()))
    {
        let err_body = jsonrpc_error_value(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC id must be string or number, never null",
        );
        write_http_json_response(stream, 400, "Bad Request", &[], &err_body).await?;
        return Ok(());
    }

    let req_id = obj.get("id").cloned().unwrap_or(Value::Null);

    // Enforce SEP-2243 Header–Body Equivalence -> HTTP 400 + JSON-RPC -32020.
    if let Err(err) = validate_http_header_equivalence(&req.original_headers, &body) {
        let err_body = jsonrpc_error_value(
            req_id,
            JSONRPC_ERR_HEADER_MISMATCH,
            &format!("HeaderMismatch: {err}"),
        );
        write_http_json_response(stream, 400, "Bad Request", &[], &err_body).await?;
        return Ok(());
    }

    let is_initialize = obj.get("method").and_then(Value::as_str) == Some("initialize");

    // In dual-era legacy mode, validate any supplied Mcp-Session-Id on non-initialize calls.
    if !security.stateless_only_2026
        && !is_initialize
        && let Some(ref sid) = session_hdr
        && !sessions.contains(sid)
    {
        write_http_plain_response(stream, 404, "Not Found", b"unknown or terminated session")
            .await?;
        return Ok(());
    }

    // Dispatch to JSON-RPC handler.
    let maybe_resp = handler.handle(body).await;
    let Some(resp_val) = maybe_resp else {
        write_http_response(&mut *stream, 202, "Accepted", "", &[], b"").await?;
        return Ok(());
    };

    // Mint a legacy Mcp-Session-Id on successful `initialize` when not in stateless-only mode.
    let minted_session =
        if !security.stateless_only_2026 && is_initialize && resp_val.get("error").is_none() {
            Some(sessions.create_session()?)
        } else {
            None
        };

    let accept_sse_only = req
        .lower_headers
        .get("accept")
        .is_some_and(|a| prefers_sse_only(a));

    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(ref sid) = minted_session {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    if accept_sse_only {
        extra_headers.push(("X-Accel-Buffering", "no"));
        let json_line = serde_json::to_string(&resp_val)?;
        let sse_payload = format!("event: message\ndata: {json_line}\n\n");
        write_http_response(
            stream,
            200,
            "OK",
            "text/event-stream",
            &extra_headers,
            sse_payload.as_bytes(),
        )
        .await?;
    } else {
        write_http_json_response(stream, 200, "OK", &extra_headers, &resp_val).await?;
    }

    Ok(())
}

fn is_valid_json_content_type(ct: &str) -> bool {
    let mut parts = ct.split(';');
    let Some(media_type) = parts.next() else {
        return false;
    };
    if !media_type.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return false;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if !key.eq_ignore_ascii_case("charset") || !val.eq_ignore_ascii_case("utf-8") {
            return false;
        }
    }
    true
}

fn prefers_sse_only(accept: &str) -> bool {
    let mut has_sse = false;
    let mut has_json_or_wildcard = false;
    for item in accept.split(',') {
        let media = item.split(';').next().unwrap_or("").trim();
        if media.eq_ignore_ascii_case("text/event-stream") {
            has_sse = true;
        } else if media.eq_ignore_ascii_case("application/json")
            || media == "*/*"
            || media.eq_ignore_ascii_case("application/*")
        {
            has_json_or_wildcard = true;
        }
    }
    has_sse && !has_json_or_wildcard
}

fn jsonrpc_error_value(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    original_headers: BTreeMap<String, String>,
    lower_headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpParseFailure {
    status: u16,
    reason: &'static str,
    message: String,
}

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    security: &HttpSecurityConfig,
) -> Result<Option<ParsedHttpRequest>, HttpParseFailure> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];

    let (method, path, original_headers, lower_headers, content_length, is_chunked, head_len) = loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(head_len)) => {
                let method = req
                    .method
                    .ok_or_else(|| HttpParseFailure {
                        status: 400,
                        reason: "Bad Request",
                        message: "missing HTTP method".to_owned(),
                    })?
                    .to_owned();
                let path = req
                    .path
                    .ok_or_else(|| HttpParseFailure {
                        status: 400,
                        reason: "Bad Request",
                        message: "missing HTTP path".to_owned(),
                    })?
                    .to_owned();

                let mut original_headers = BTreeMap::new();
                let mut lower_headers = BTreeMap::new();
                let mut content_length: Option<usize> = None;
                let mut is_chunked = false;

                for h in req.headers {
                    let val_str = std::str::from_utf8(h.value)
                        .map_err(|_| HttpParseFailure {
                            status: 400,
                            reason: "Bad Request",
                            message: "non-UTF-8 HTTP header value".to_owned(),
                        })?
                        .trim()
                        .to_owned();
                    let lower = h.name.to_ascii_lowercase();

                    if lower == "content-length" {
                        let parsed_len: usize = val_str.parse().map_err(|_| HttpParseFailure {
                            status: 400,
                            reason: "Bad Request",
                            message: "invalid Content-Length header".to_owned(),
                        })?;
                        if let Some(prev) = content_length
                            && prev != parsed_len
                        {
                            return Err(HttpParseFailure {
                                status: 400,
                                reason: "Bad Request",
                                message: "conflicting duplicate Content-Length headers".to_owned(),
                            });
                        }
                        content_length = Some(parsed_len);
                    } else if lower == "transfer-encoding" {
                        if !val_str.eq_ignore_ascii_case("chunked") {
                            return Err(HttpParseFailure {
                                status: 400,
                                reason: "Bad Request",
                                message: format!("unsupported Transfer-Encoding '{val_str}'"),
                            });
                        }
                        is_chunked = true;
                    }

                    // Reject duplicate security-sensitive or mirrored headers.
                    if lower_headers.contains_key(&lower)
                        && (matches!(
                            lower.as_str(),
                            "origin"
                                | "authorization"
                                | "content-type"
                                | "content-encoding"
                                | "mcp-protocol-version"
                                | "mcp-method"
                                | "mcp-name"
                                | "mcp-session-id"
                        ) || lower.starts_with(HEADER_PREFIX_MCP_PARAM))
                    {
                        return Err(HttpParseFailure {
                            status: 400,
                            reason: "Bad Request",
                            message: format!("duplicate HTTP header '{}'", h.name),
                        });
                    }

                    original_headers.insert(h.name.to_owned(), val_str.clone());
                    lower_headers.insert(lower, val_str);
                }

                if is_chunked && content_length.is_some() {
                    return Err(HttpParseFailure {
                        status: 400,
                        reason: "Bad Request",
                        message: "conflicting Transfer-Encoding and Content-Length headers"
                            .to_owned(),
                    });
                }

                break (
                    method,
                    path,
                    original_headers,
                    lower_headers,
                    content_length,
                    is_chunked,
                    head_len,
                );
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= security.max_header_bytes {
                    return Err(HttpParseFailure {
                        status: 431,
                        reason: "Request Header Fields Too Large",
                        message: "HTTP headers exceed max_header_bytes".to_owned(),
                    });
                }
                let n = reader
                    .read(&mut chunk)
                    .await
                    .map_err(|err| HttpParseFailure {
                        status: 400,
                        reason: "Bad Request",
                        message: format!("I/O error reading request headers: {err}"),
                    })?;
                if n == 0 {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(HttpParseFailure {
                        status: 400,
                        reason: "Bad Request",
                        message: "unexpected EOF while reading HTTP headers".to_owned(),
                    });
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(httparse::Error::TooManyHeaders) => {
                return Err(HttpParseFailure {
                    status: 431,
                    reason: "Request Header Fields Too Large",
                    message: "too many HTTP headers".to_owned(),
                });
            }
            Err(err) => {
                return Err(HttpParseFailure {
                    status: 400,
                    reason: "Bad Request",
                    message: format!("malformed HTTP request: {err}"),
                });
            }
        }
    };

    let initial_body = buf[head_len..].to_vec();
    let body = if is_chunked {
        read_chunked_stream(reader, initial_body, security.max_body_bytes)
            .await
            .map_err(|err| {
                let status = if err.to_string().contains("exceeds limit") {
                    413
                } else {
                    400
                };
                HttpParseFailure {
                    status,
                    reason: if status == 413 {
                        "Payload Too Large"
                    } else {
                        "Bad Request"
                    },
                    message: err.to_string(),
                }
            })?
    } else if let Some(expected_len) = content_length {
        if expected_len > security.max_body_bytes {
            return Err(HttpParseFailure {
                status: 413,
                reason: "Payload Too Large",
                message: format!(
                    "Content-Length {expected_len} exceeds limit {}",
                    security.max_body_bytes
                ),
            });
        }
        read_exact_body(reader, initial_body, expected_len)
            .await
            .map_err(|err| HttpParseFailure {
                status: 400,
                reason: "Bad Request",
                message: err.to_string(),
            })?
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        original_headers,
        lower_headers,
        body,
    }))
}

async fn read_exact_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut body: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, GuardError> {
    if body.len() >= expected_len {
        body.truncate(expected_len);
        return Ok(body);
    }
    let remaining = expected_len - body.len();
    let old_len = body.len();
    body.resize(old_len + remaining, 0);
    reader.read_exact(&mut body[old_len..]).await?;
    Ok(body)
}

async fn read_chunked_stream<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut raw: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, GuardError> {
    let max_wire_bytes = max_bytes.saturating_add(64 * 1024);
    let mut chunk = [0u8; 4096];
    loop {
        let has_terminator = raw.windows(5).any(|w| w == b"0\r\n\r\n")
            || (raw.starts_with(b"0\r\n") && raw.ends_with(b"\r\n\r\n"));
        if has_terminator && let Ok(decoded) = decode_chunked_body(&raw, max_bytes) {
            return Ok(decoded);
        }
        if raw.len() > max_wire_bytes {
            return Err(GuardError::Protocol(format!(
                "chunked HTTP body exceeds limit ({max_bytes} bytes)"
            )));
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return decode_chunked_body(&raw, max_bytes);
        }
        raw.extend_from_slice(&chunk[..n]);
    }
}

async fn write_http_error_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    err: &HttpParseFailure,
) -> Result<(), GuardError> {
    write_http_plain_response(writer, err.status, err.reason, err.message.as_bytes()).await
}

async fn write_http_plain_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Result<(), GuardError> {
    write_http_response(
        writer,
        status,
        reason,
        "text/plain; charset=utf-8",
        &[],
        body,
    )
    .await
}

async fn write_http_json_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> Result<(), GuardError> {
    let encoded = serde_json::to_vec(body)?;
    write_http_response(
        writer,
        status,
        reason,
        "application/json",
        extra_headers,
        &encoded,
    )
    .await
}

async fn write_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), GuardError> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nCache-Control: private, no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if !content_type.is_empty() {
        head.push_str("Content-Type: ");
        head.push_str(content_type);
        head.push_str("\r\n");
    }
    for (k, v) in extra_headers {
        if k.bytes().any(|b| b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(GuardError::Protocol(
                "forbidden CRLF in outbound HTTP response header".to_owned(),
            ));
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Streamable HTTP Upstream Client (`UpstreamHttpClient`)
// ---------------------------------------------------------------------------

/// Dual-era Streamable HTTP upstream MCP client implementing [`UpstreamBackend`].
///
/// Automatically probes `server/discover` (`2026-07-28`) and falls back cleanly
/// to legacy `initialize` + `notifications/initialized` (`2025-11-25` / `2024-11-05`),
/// supporting both `application/json` and `text/event-stream` (including chunked
/// transfer encoding and `:` SSE keep-alive comment lines).
#[derive(Debug)]
pub struct UpstreamHttpClient {
    config: HttpUpstreamConfig,
    era: ProtocolEra,
    session_id: Mutex<Option<String>>,
    next_request_id: AtomicU64,
}

struct HttpRpcResponse {
    status: u16,
    session_id: Option<String>,
    body: Option<Value>,
}

impl UpstreamHttpClient {
    /// Connect to a Streamable HTTP MCP upstream and run the dual-era startup probe.
    pub async fn connect(config: HttpUpstreamConfig) -> Result<Self, GuardError> {
        validate_upstream_config(&config)?;

        let mut client = Self {
            era: config
                .preferred_era
                .unwrap_or(ProtocolEra::Stateless2026_07_28),
            config,
            session_id: Mutex::new(None),
            next_request_id: AtomicU64::new(1),
        };

        match client.config.preferred_era {
            Some(ProtocolEra::Stateless2026_07_28) => {
                let probed = client.probe_modern_discover().await?;
                if !probed {
                    return Err(GuardError::Protocol(
                        "upstream rejected required 2026-07-28 server/discover probe".to_owned(),
                    ));
                }
                client.era = ProtocolEra::Stateless2026_07_28;
            }
            Some(era @ (ProtocolEra::Stateful2025_11_25 | ProtocolEra::Legacy2024_11_05)) => {
                let negotiated = client.handshake_legacy_initialize(era).await?;
                client.era = negotiated;
            }
            None => {
                if client.probe_modern_discover().await? {
                    client.era = ProtocolEra::Stateless2026_07_28;
                } else {
                    let negotiated = client
                        .handshake_legacy_initialize(ProtocolEra::Stateful2025_11_25)
                        .await?;
                    client.era = negotiated;
                }
            }
        }

        Ok(client)
    }

    /// Return the currently active legacy `Mcp-Session-Id`, if any.
    #[must_use]
    pub fn session_id(&self) -> Option<String> {
        self.session_id.lock().ok().and_then(|g| g.clone())
    }

    async fn probe_modern_discover(&self) -> Result<bool, GuardError> {
        let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "server/discover",
            "params": {
                "_meta": {
                    META_PROTOCOL_VERSION_KEY: ProtocolEra::Stateless2026_07_28.as_version_str(),
                    META_CLIENT_CAPABILITIES_KEY: {}
                }
            }
        });
        let resp = self
            .send_post_rpc(ProtocolEra::Stateless2026_07_28, &req, Some(req_id))
            .await;
        match resp {
            Ok(rpc) if rpc.status == 200 => {
                let Some(val) = rpc.body else {
                    return Ok(false);
                };
                if val.get("result").is_some() {
                    return Ok(true);
                }
                if let Some(code) = val
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_i64)
                    && matches!(
                        code,
                        JSONRPC_ERR_HEADER_MISMATCH
                            | JSONRPC_ERR_MISSING_CAPABILITY
                            | JSONRPC_ERR_UNSUPPORTED_PROTOCOL_VERSION
                    )
                {
                    return Ok(true);
                }
                Ok(false)
            }
            Ok(_) | Err(_) => Ok(false),
        }
    }

    async fn handshake_legacy_initialize(
        &self,
        requested_era: ProtocolEra,
    ) -> Result<ProtocolEra, GuardError> {
        let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": requested_era.as_version_str(),
                "capabilities": {},
                "clientInfo": {
                    "name": "daemon-mesh-guard",
                    "version": "0.1.0"
                }
            }
        });
        let rpc = self
            .send_post_rpc(requested_era, &req, Some(req_id))
            .await?;
        if rpc.status != 200 {
            return Err(GuardError::Protocol(format!(
                "upstream legacy initialize failed with HTTP {}",
                rpc.status
            )));
        }
        let body = rpc.body.ok_or_else(|| {
            GuardError::Protocol("upstream legacy initialize returned empty body".to_owned())
        })?;
        if let Some(err) = body.get("error") {
            return Err(GuardError::Protocol(format!(
                "upstream legacy initialize returned JSON-RPC error: {err}"
            )));
        }
        if let Some(sid) = rpc.session_id
            && let Ok(mut guard) = self.session_id.lock()
        {
            *guard = Some(sid);
        }

        let negotiated = body
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
            .and_then(ProtocolEra::from_version_str)
            .unwrap_or(requested_era);

        // Complete legacy handshake with `notifications/initialized`.
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let notif_resp = self.send_post_rpc(negotiated, &notif, None).await?;
        if !matches!(notif_resp.status, 200 | 202 | 204) {
            return Err(GuardError::Protocol(format!(
                "upstream notifications/initialized failed with HTTP {}",
                notif_resp.status
            )));
        }

        Ok(negotiated)
    }

    async fn send_post_rpc(
        &self,
        era: ProtocolEra,
        body: &Value,
        expected_id: Option<u64>,
    ) -> Result<HttpRpcResponse, GuardError> {
        let body_bytes = serde_json::to_vec(body)?;
        let mut headers = encode_mirrored_headers(era, body);
        if era != ProtocolEra::Stateless2026_07_28
            && let Some(sid) = self.session_id()
        {
            headers.insert("Mcp-Session-Id".to_owned(), sid);
        }

        let raw_req = build_http_request_bytes("POST", &self.config, &headers, Some(&body_bytes))?;
        let io_timeout = Duration::from_millis(self.config.request_timeout_ms.max(1));
        timeout(io_timeout, async {
            let mut stream =
                TcpStream::connect((self.config.host.as_str(), self.config.port)).await?;
            stream.write_all(&raw_req).await?;
            stream.flush().await?;
            read_http_response(&mut stream, &self.config, expected_id).await
        })
        .await
        .map_err(|_| {
            GuardError::Protocol(format!(
                "HTTP request to {}:{} timed out after {} ms",
                self.config.host, self.config.port, self.config.request_timeout_ms
            ))
        })?
    }

    async fn send_delete_session(&self, sid: &str) -> Result<(), GuardError> {
        let mut headers = BTreeMap::new();
        headers.insert("Mcp-Session-Id".to_owned(), sid.to_owned());
        let raw_req = build_http_request_bytes("DELETE", &self.config, &headers, None)?;
        let io_timeout = Duration::from_millis(self.config.request_timeout_ms.max(1));
        let _ = timeout(io_timeout, async {
            let mut stream =
                TcpStream::connect((self.config.host.as_str(), self.config.port)).await?;
            stream.write_all(&raw_req).await?;
            stream.flush().await?;
            let _ = read_http_response(&mut stream, &self.config, None).await;
            Ok::<(), GuardError>(())
        })
        .await;
        Ok(())
    }
}

impl UpstreamBackend for UpstreamHttpClient {
    fn server_id(&self) -> &str {
        &self.config.server_id
    }

    fn protocol_era(&self) -> ProtocolEra {
        self.era
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<ToolDescriptor>, GuardError>> {
        Box::pin(async move {
            let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            let params = if self.era == ProtocolEra::Stateless2026_07_28 {
                json!({
                    "_meta": {
                        META_PROTOCOL_VERSION_KEY: ProtocolEra::Stateless2026_07_28.as_version_str(),
                        META_CLIENT_CAPABILITIES_KEY: {}
                    }
                })
            } else {
                json!({})
            };
            let req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/list",
                "params": params
            });
            let rpc = self.send_post_rpc(self.era, &req, Some(req_id)).await?;
            if rpc.status != 200 {
                return Err(GuardError::Protocol(format!(
                    "upstream tools/list returned HTTP {}",
                    rpc.status
                )));
            }
            let body = rpc.body.ok_or_else(|| {
                GuardError::Protocol("upstream tools/list returned empty response".to_owned())
            })?;
            if let Some(err) = body.get("error") {
                return Err(GuardError::Protocol(format!(
                    "upstream tools/list JSON-RPC error: {err}"
                )));
            }
            let tools_val = body
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    GuardError::Protocol(
                        "upstream tools/list response missing result.tools array".to_owned(),
                    )
                })?;

            let mut out = Vec::with_capacity(tools_val.len());
            for item in tools_val {
                let desc: ToolDescriptor = serde_json::from_value(item.clone())?;
                out.push(desc);
            }
            Ok(out)
        })
    }

    fn call_tool(
        &self,
        raw_tool_name: String,
        arguments: Value,
        meta: Option<Value>,
    ) -> BoxFuture<'_, Result<Value, GuardError>> {
        Box::pin(async move {
            let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            let mut params_map = Map::new();
            params_map.insert("name".to_owned(), Value::String(raw_tool_name.clone()));
            params_map.insert("arguments".to_owned(), arguments);

            let mut meta_map = match meta {
                Some(Value::Object(m)) => m,
                _ => Map::new(),
            };
            if self.era == ProtocolEra::Stateless2026_07_28 {
                meta_map
                    .entry(META_PROTOCOL_VERSION_KEY.to_owned())
                    .or_insert_with(|| {
                        Value::String(ProtocolEra::Stateless2026_07_28.as_version_str().to_owned())
                    });
                meta_map
                    .entry(META_CLIENT_CAPABILITIES_KEY.to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
            }
            if !meta_map.is_empty() {
                params_map.insert("_meta".to_owned(), Value::Object(meta_map));
            }

            let req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": Value::Object(params_map),
            });
            let rpc = self.send_post_rpc(self.era, &req, Some(req_id)).await?;
            if rpc.status != 200 {
                return Err(GuardError::Protocol(format!(
                    "upstream tools/call returned HTTP {}",
                    rpc.status
                )));
            }
            let body = rpc.body.ok_or_else(|| {
                GuardError::Protocol("upstream tools/call returned empty response".to_owned())
            })?;
            if let Some(err) = body.get("error") {
                return Err(GuardError::Protocol(format!(
                    "upstream tools/call JSON-RPC error: {err}"
                )));
            }
            let result = body.get("result").cloned().ok_or_else(|| {
                GuardError::Protocol("upstream tools/call missing JSON-RPC result".to_owned())
            })?;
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
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), GuardError>> {
        Box::pin(async move {
            let active_sid = self.session_id.lock().ok().and_then(|mut g| g.take());
            if let Some(sid) = active_sid {
                self.send_delete_session(&sid).await?;
            }
            Ok(())
        })
    }
}

fn validate_upstream_config(config: &HttpUpstreamConfig) -> Result<(), GuardError> {
    if config.server_id.is_empty() {
        return Err(GuardError::Protocol(
            "HttpUpstreamConfig.server_id must not be empty".to_owned(),
        ));
    }
    if config.host.is_empty()
        || config
            .host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(GuardError::Protocol(
            "HttpUpstreamConfig.host contains invalid whitespace or control bytes".to_owned(),
        ));
    }
    if !config.endpoint_path.starts_with('/')
        || config
            .endpoint_path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(GuardError::Protocol(
            "HttpUpstreamConfig.endpoint_path must start with '/' and contain no whitespace"
                .to_owned(),
        ));
    }
    if let Some(ref token) = config.bearer_token
        && token.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        return Err(GuardError::Protocol(
            "HttpUpstreamConfig.bearer_token contains forbidden CRLF".to_owned(),
        ));
    }
    Ok(())
}

fn build_http_request_bytes(
    method: &str,
    config: &HttpUpstreamConfig,
    extra_headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, GuardError> {
    let host_header = if config.host.contains(':') && !config.host.starts_with('[') {
        format!("[{}]:{}", config.host, config.port)
    } else {
        format!("{}:{}", config.host, config.port)
    };
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\n",
        config.endpoint_path
    );
    if let Some(ref token) = config.bearer_token {
        head.push_str("Authorization: Bearer ");
        head.push_str(token);
        head.push_str("\r\n");
    }
    if let Some(b) = body {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    for (k, v) in extra_headers {
        if k.bytes().any(|b| b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(GuardError::Protocol(format!(
                "forbidden CRLF in outbound HTTP header '{k}'"
            )));
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    Ok(out)
}

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    config: &HttpUpstreamConfig,
    expected_id: Option<u64>,
) -> Result<HttpRpcResponse, GuardError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];

    let (status, lower_headers, head_len) = loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&buf) {
            Ok(httparse::Status::Complete(head_len)) => {
                let status = resp.code.ok_or_else(|| {
                    GuardError::Protocol("HTTP response missing status code".to_owned())
                })?;
                let mut lower_headers = BTreeMap::new();
                for h in resp.headers {
                    let val = std::str::from_utf8(h.value)
                        .map_err(|_| {
                            GuardError::Protocol("non-UTF-8 HTTP response header".to_owned())
                        })?
                        .trim()
                        .to_owned();
                    lower_headers.insert(h.name.to_ascii_lowercase(), val);
                }
                break (status, lower_headers, head_len);
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= config.max_header_bytes {
                    return Err(GuardError::Protocol(
                        "upstream HTTP response headers exceed max_header_bytes".to_owned(),
                    ));
                }
                let n = reader.read(&mut chunk).await?;
                if n == 0 {
                    return Err(GuardError::Protocol(
                        "unexpected EOF reading upstream HTTP response headers".to_owned(),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) => {
                return Err(GuardError::Protocol(format!(
                    "malformed upstream HTTP response: {err}"
                )));
            }
        }
    };

    let session_id = lower_headers.get("mcp-session-id").cloned();
    if matches!(status, 202 | 204 | 304) {
        return Ok(HttpRpcResponse {
            status,
            session_id,
            body: None,
        });
    }

    let initial_body = buf[head_len..].to_vec();
    let is_chunked = lower_headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));
    let content_length: Option<usize> = match lower_headers.get("content-length") {
        Some(raw_len) => Some(raw_len.parse().map_err(|_| {
            GuardError::Protocol("invalid upstream Content-Length header".to_owned())
        })?),
        None => None,
    };

    let raw_body = if is_chunked {
        read_chunked_stream(reader, initial_body, config.max_response_bytes).await?
    } else if let Some(expected_len) = content_length {
        if expected_len > config.max_response_bytes {
            return Err(GuardError::Protocol(format!(
                "upstream HTTP response exceeds max_response_bytes ({})",
                config.max_response_bytes
            )));
        }
        read_exact_body(reader, initial_body, expected_len).await?
    } else {
        read_until_eof_bounded(reader, initial_body, config.max_response_bytes).await?
    };

    if raw_body.is_empty() {
        return Ok(HttpRpcResponse {
            status,
            session_id,
            body: None,
        });
    }

    let content_type = lower_headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("application/json");
    let media_type = content_type.split(';').next().unwrap_or("").trim();

    let parsed_body = if media_type.eq_ignore_ascii_case("text/event-stream") {
        let events = parse_sse_jsonrpc_events(&raw_body)?;
        select_sse_response_event(events, expected_id)
    } else if media_type.eq_ignore_ascii_case("application/json") {
        Some(serde_json::from_slice::<Value>(&raw_body)?)
    } else if status >= 400 {
        // Non-JSON HTTP error body: surface cleanly via status code without crashing JSON decode.
        None
    } else {
        return Err(GuardError::Protocol(format!(
            "unsupported upstream HTTP Content-Type '{content_type}'"
        )));
    };

    Ok(HttpRpcResponse {
        status,
        session_id,
        body: parsed_body,
    })
}

async fn read_until_eof_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut body: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, GuardError> {
    let mut chunk = [0u8; 4096];
    loop {
        if body.len() > max_bytes {
            return Err(GuardError::Protocol(format!(
                "upstream HTTP response exceeds max_response_bytes ({max_bytes})"
            )));
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&chunk[..n]);
    }
}

fn select_sse_response_event(events: Vec<Value>, expected_id: Option<u64>) -> Option<Value> {
    if let Some(target_id) = expected_id
        && let Some(found) = events
            .iter()
            .find(|ev| ev.get("id").and_then(Value::as_u64) == Some(target_id))
    {
        return Some(found.clone());
    }
    events
        .into_iter()
        .rev()
        .find(|ev| ev.get("result").is_some() || ev.get("error").is_some())
}

// ---------------------------------------------------------------------------
// 6. Unit & Live Loopback Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    /// Dual-era mock MCP JSON-RPC handler supporting both `2026-07-28` (`server/discover`)
    /// and legacy `2025-11-25` (`initialize` + `notifications/initialized`).
    struct MockDualEraHandler {
        support_modern_2026: bool,
    }

    impl HttpJsonRpcHandler for MockDualEraHandler {
        fn handle(&self, body: Value) -> BoxFuture<'_, Option<Value>> {
            let support_modern = self.support_modern_2026;
            Box::pin(async move {
                let id = body.get("id").cloned();
                let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                let Some(id_val) = id else {
                    // Notification -> HTTP 202 Accepted.
                    return None;
                };

                match method {
                    "server/discover" => {
                        if support_modern {
                            Some(json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "result": {
                                    "resultType": "complete",
                                    "cacheScope": "private",
                                    "ttlMs": 30000,
                                    "capabilities": { "tools": { "listChanged": true } },
                                    "_meta": {
                                        "io.modelcontextprotocol/serverInfo": {
                                            "name": "mock-http-mcp",
                                            "version": "1.0.0"
                                        }
                                    }
                                }
                            }))
                        } else {
                            Some(jsonrpc_error_value(id_val, -32601, "Method not found"))
                        }
                    }
                    "initialize" => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": { "tools": { "listChanged": true } },
                            "serverInfo": { "name": "mock-http-mcp", "version": "1.0.0" }
                        }
                    })),
                    "tools/list" => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "tools": [
                                {
                                    "name": "echo.say",
                                    "description": "Echo a message",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "text": { "type": "string" },
                                            "count": { "type": "integer" }
                                        },
                                        "required": ["text"]
                                    },
                                    "annotations": {
                                        "readOnlyHint": true,
                                        "openWorldHint": false
                                    }
                                }
                            ]
                        }
                    })),
                    "tools/call" => {
                        let name = body["params"]["name"].as_str().unwrap_or("");
                        let args = body["params"]["arguments"].clone();
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "content": [{ "type": "text", "text": format!("{name}:{args}") }],
                                "isError": false
                            }
                        }))
                    }
                    _ => Some(jsonrpc_error_value(id_val, -32601, "Method not found")),
                }
            })
        }
    }

    async fn send_raw_http(addr: SocketAddr, raw_request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(raw_request.as_bytes())
            .await
            .expect("write");
        stream.flush().await.expect("flush");
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.expect("read");
        String::from_utf8(out).expect("utf8")
    }

    #[test]
    fn origin_validation_blocks_dns_rebinding_and_allows_loopback() {
        let mut cfg = HttpSecurityConfig::default();
        // Absent Origin allowed for non-browser clients.
        assert!(cfg.validate_origin(None));
        // Valid loopback origins.
        assert!(cfg.validate_origin(Some("http://localhost")));
        assert!(cfg.validate_origin(Some("https://localhost:8443")));
        assert!(cfg.validate_origin(Some("http://127.0.0.1:3000")));
        assert!(cfg.validate_origin(Some("http://[::1]:9000")));
        assert!(cfg.validate_origin(Some("https://[::1]")));

        // DNS-rebinding & malformed origins MUST be rejected.
        assert!(!cfg.validate_origin(Some("http://evil.example")));
        assert!(!cfg.validate_origin(Some("http://localhost.evil.example")));
        assert!(!cfg.validate_origin(Some("http://127.0.0.1.nip.io")));
        assert!(!cfg.validate_origin(Some("http://localhost@evil.example")));
        assert!(!cfg.validate_origin(Some("http://localhost/path")));
        assert!(!cfg.validate_origin(Some("http://localhost?q=1")));
        assert!(!cfg.validate_origin(Some("http://localhost:0")));
        assert!(!cfg.validate_origin(Some("ftp://localhost")));
        assert!(!cfg.validate_origin(Some("null")));
        assert!(!cfg.validate_origin(Some("")));

        // Explicit allowlisted origin works while unrelated host remains rejected.
        cfg.allowed_origins
            .insert("https://trusted.internal:8443".to_owned());
        assert!(cfg.validate_origin(Some("https://trusted.internal:8443")));
        assert!(!cfg.validate_origin(Some("https://untrusted.internal:8443")));
    }

    #[test]
    fn bind_addr_refuses_non_loopback_unless_explicitly_opted_in() {
        let mut cfg = HttpSecurityConfig::default();
        let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        assert!(cfg.validate_bind_addr(loopback).is_ok());
        assert!(cfg.validate_bind_addr(non_loopback).is_err());

        cfg.allow_non_loopback_bind = true;
        assert!(cfg.validate_bind_addr(non_loopback).is_ok());
    }

    #[test]
    fn sep_2243_header_body_equivalence_validates_ascii_base64_and_rejects_mismatch() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "fs.write",
                "arguments": {
                    "path": "/workspace/hello world.txt",
                    "count": 42,
                    "dryRun": true,
                    "nested": { "k": "v" }
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });

        let encoded = encode_mirrored_headers(ProtocolEra::Stateless2026_07_28, &body);
        assert_eq!(
            encoded.get("MCP-Protocol-Version").map(String::as_str),
            Some("2026-07-28")
        );
        assert_eq!(
            encoded.get("Mcp-Method").map(String::as_str),
            Some("tools/call")
        );
        assert_eq!(
            encoded.get("Mcp-Name").map(String::as_str),
            Some("fs.write")
        );
        // Spaces in `path` force `=?base64?...?=` sentinel encoding.
        assert!(
            encoded
                .get("Mcp-Param-path")
                .is_some_and(|v| v.starts_with("=?base64?") && v.ends_with("?="))
        );
        assert_eq!(
            encoded.get("Mcp-Param-count").map(String::as_str),
            Some("42")
        );
        assert_eq!(
            encoded.get("Mcp-Param-dryRun").map(String::as_str),
            Some("true")
        );
        // Non-primitive `nested` object is never mirrored.
        assert!(!encoded.contains_key("Mcp-Param-nested"));

        // Exact encoded headers validate cleanly.
        validate_http_header_equivalence(&encoded, &body).expect("valid mirrored headers");

        // Lowercased proxy headers also validate cleanly.
        let lower: BTreeMap<String, String> = encoded
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        validate_http_header_equivalence(&lower, &body).expect("lowercased mirrored headers");

        // Mismatched MCP-Protocol-Version -> ProtocolVersionMismatch.
        let mut bad_ver = encoded.clone();
        bad_ver.insert("MCP-Protocol-Version".to_owned(), "2025-11-25".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&bad_ver, &body),
            Err(HeaderEquivalenceError::ProtocolVersionMismatch { .. })
        ));

        // Mismatched Mcp-Method -> MethodMismatch.
        let mut bad_method = encoded.clone();
        bad_method.insert("Mcp-Method".to_owned(), "tools/list".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&bad_method, &body),
            Err(HeaderEquivalenceError::MethodMismatch { .. })
        ));

        // Mismatched Mcp-Name -> NameMismatch.
        let mut bad_name = encoded.clone();
        bad_name.insert("Mcp-Name".to_owned(), "fs.read".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&bad_name, &body),
            Err(HeaderEquivalenceError::NameMismatch { .. })
        ));

        // Mismatched Mcp-Param-count -> ParamMismatch.
        let mut bad_param = encoded.clone();
        bad_param.insert("Mcp-Param-count".to_owned(), "999".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&bad_param, &body),
            Err(HeaderEquivalenceError::ParamMismatch { .. })
        ));

        // Malformed base64 sentinel -> MalformedHeaderValue.
        let mut bad_b64 = encoded.clone();
        bad_b64.insert("Mcp-Param-path".to_owned(), "=?base64?!!!?=".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&bad_b64, &body),
            Err(HeaderEquivalenceError::MalformedHeaderValue { .. })
        ));

        // Mirroring a non-primitive object argument fails closed.
        let mut non_prim = encoded;
        non_prim.insert("Mcp-Param-nested".to_owned(), "{}".to_owned());
        assert!(matches!(
            validate_http_header_equivalence(&non_prim, &body),
            Err(HeaderEquivalenceError::NonPrimitiveParam { .. })
        ));
    }

    #[test]
    fn chunked_and_sse_parsers_handle_keepalive_comments_and_multiline_events() {
        let sse = concat!(
            ": keep-alive ping\r\n",
            "\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":1}}\r\n",
            "\r\n",
            ": another comment\n",
            "data: {\"jsonrpc\":\"2.0\",\n",
            "data: \"id\":9,\"result\":{\"ok\":true}}\n",
            "\n"
        );
        let chunk_1 = &sse.as_bytes()[..40];
        let chunk_2 = &sse.as_bytes()[40..];
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x};ext=1\r\n", chunk_1.len()).as_bytes());
        wire.extend_from_slice(chunk_1);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", chunk_2.len()).as_bytes());
        wire.extend_from_slice(chunk_2);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded = decode_chunked_body(&wire, 8192).expect("decode chunked");
        assert_eq!(decoded, sse.as_bytes());

        let events = parse_sse_jsonrpc_events(&decoded).expect("parse sse");
        assert_eq!(events.len(), 2);
        let selected = select_sse_response_event(events, Some(9)).expect("selected id 9");
        assert_eq!(selected["result"]["ok"], true);

        // Oversized chunked payload fails closed.
        assert!(decode_chunked_body(&wire, 16).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_enforces_origin_403_bearer_401_header_mismatch_32020_and_methods() {
        let cfg = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            security: HttpSecurityConfig {
                bearer_token: Some("s3cr3t-token".to_owned()),
                stateless_only_2026: true,
                ..HttpSecurityConfig::default()
            },
            read_timeout_ms: 5_000,
        };
        let listener = bind_mcp_http_listener(&cfg).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handler = Arc::new(MockDualEraHandler {
            support_modern_2026: true,
        });
        let server_task = tokio::spawn(serve_mcp_http(listener, handler, cfg));

        // 1) Malicious Origin -> 403 Forbidden with Cache-Control: private, no-store.
        let r_origin = send_raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nAuthorization: Bearer s3cr3t-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(r_origin.starts_with("HTTP/1.1 403 Forbidden"), "{r_origin}");
        assert!(r_origin.contains("Cache-Control: private, no-store"));

        // 2) Wrong Bearer token -> 401 Unauthorized.
        let r_auth = send_raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nAuthorization: Bearer wrong-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(r_auth.starts_with("HTTP/1.1 401 Unauthorized"), "{r_auth}");

        // 3) GET in stateless 2026 mode -> 405 Method Not Allowed.
        let r_get = send_raw_http(
            addr,
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\n\r\n",
        )
        .await;
        assert!(
            r_get.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{r_get}"
        );

        // 4) SEP-2243 HeaderMismatch -> HTTP 400 + JSON-RPC -32020.
        let call_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo.say","arguments":{"text":"hi"}}}"#;
        let r_mismatch = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\nContent-Type: application/json\r\nMcp-Method: tools/call\r\nMcp-Name: other.tool\r\nContent-Length: {}\r\n\r\n{}",
                call_body.len(),
                call_body
            ),
        )
        .await;
        assert!(
            r_mismatch.starts_with("HTTP/1.1 400 Bad Request"),
            "{r_mismatch}"
        );
        assert!(r_mismatch.contains("-32020"), "{r_mismatch}");

        // 5) Notification -> 202 Accepted.
        let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let r_notif = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                notif_body.len(),
                notif_body
            ),
        )
        .await;
        assert!(r_notif.starts_with("HTTP/1.1 202 Accepted"), "{r_notif}");

        // 6) Valid request with `Accept: text/event-stream` returns SSE with X-Accel-Buffering: no.
        let r_sse = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: tools/call\r\nMcp-Name: echo.say\r\nContent-Length: {}\r\n\r\n{}",
                call_body.len(),
                call_body
            ),
        )
        .await;
        assert!(r_sse.starts_with("HTTP/1.1 200 OK"), "{r_sse}");
        assert!(r_sse.contains("Content-Type: text/event-stream"), "{r_sse}");
        assert!(r_sse.contains("X-Accel-Buffering: no"), "{r_sse}");
        assert!(r_sse.contains("data: "), "{r_sse}");

        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_upstream_http_client_modern_2026_and_legacy_2025_roundtrip() {
        // --- A. Modern 2026-07-28 stateless server ---
        let modern_cfg = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            security: HttpSecurityConfig {
                bearer_token: Some("tok-modern".to_owned()),
                stateless_only_2026: true,
                ..HttpSecurityConfig::default()
            },
            read_timeout_ms: 5_000,
        };
        let modern_listener = bind_mcp_http_listener(&modern_cfg).await.expect("bind");
        let modern_addr = modern_listener.local_addr().expect("addr");
        let modern_task = tokio::spawn(serve_mcp_http(
            modern_listener,
            Arc::new(MockDualEraHandler {
                support_modern_2026: true,
            }),
            modern_cfg,
        ));

        let mut modern_up_cfg =
            HttpUpstreamConfig::from_loopback("srv-modern", modern_addr, "/mcp");
        modern_up_cfg.bearer_token = Some("tok-modern".to_owned());
        let modern_client = UpstreamHttpClient::connect(modern_up_cfg)
            .await
            .expect("connect modern");
        assert_eq!(
            modern_client.protocol_era(),
            ProtocolEra::Stateless2026_07_28
        );
        assert!(modern_client.session_id().is_none());

        let tools = modern_client.list_tools().await.expect("modern list_tools");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "echo.say");

        let call_res = modern_client
            .call_tool(
                "echo.say".to_owned(),
                json!({ "text": "hello world", "count": 3 }),
                None,
            )
            .await
            .expect("modern call_tool");
        assert_eq!(call_res["isError"], false);
        modern_client.shutdown().await.expect("modern shutdown");
        modern_task.abort();

        // --- B. Legacy 2025-11-25 stateful server with Mcp-Session-Id & DELETE ---
        let legacy_cfg = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            security: HttpSecurityConfig {
                stateless_only_2026: false,
                ..HttpSecurityConfig::default()
            },
            read_timeout_ms: 5_000,
        };
        let legacy_listener = bind_mcp_http_listener(&legacy_cfg).await.expect("bind");
        let legacy_addr = legacy_listener.local_addr().expect("addr");
        let legacy_task = tokio::spawn(serve_mcp_http(
            legacy_listener,
            Arc::new(MockDualEraHandler {
                support_modern_2026: false,
            }),
            legacy_cfg,
        ));

        let legacy_up_cfg = HttpUpstreamConfig::from_loopback("srv-legacy", legacy_addr, "/mcp");
        let legacy_client = UpstreamHttpClient::connect(legacy_up_cfg)
            .await
            .expect("connect legacy");
        assert_eq!(
            legacy_client.protocol_era(),
            ProtocolEra::Stateful2025_11_25
        );
        let sid = legacy_client
            .session_id()
            .expect("legacy server minted Mcp-Session-Id");
        assert_eq!(sid.len(), 64);

        let legacy_tools = legacy_client.list_tools().await.expect("legacy list_tools");
        assert_eq!(legacy_tools.len(), 1);
        let legacy_call = legacy_client
            .call_tool("echo.say".to_owned(), json!({ "text": "legacy" }), None)
            .await
            .expect("legacy call_tool");
        assert_eq!(legacy_call["isError"], false);

        // Shutdown sends DELETE /mcp with Mcp-Session-Id; subsequent request using old sid returns 404.
        legacy_client.shutdown().await.expect("legacy shutdown");
        assert!(legacy_client.session_id().is_none());

        let stale_body = r#"{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}"#;
        let stale_resp = send_raw_http(
            legacy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\n\r\n{}",
                stale_body.len(),
                stale_body
            ),
        )
        .await;
        assert!(
            stale_resp.starts_with("HTTP/1.1 404 Not Found"),
            "{stale_resp}"
        );

        legacy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_rejects_batches_null_ids_compression_bad_content_type_and_oversized_bodies() {
        let cfg = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            security: HttpSecurityConfig {
                max_body_bytes: 128,
                stateless_only_2026: true,
                ..HttpSecurityConfig::default()
            },
            read_timeout_ms: 5_000,
        };
        let listener = bind_mcp_http_listener(&cfg).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(serve_mcp_http(
            listener,
            Arc::new(MockDualEraHandler {
                support_modern_2026: true,
            }),
            cfg,
        ));

        // 1) JSON-RPC batch array -> 400 + -32600.
        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#;
        let r_batch = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                batch.len(),
                batch
            ),
        )
        .await;
        assert!(r_batch.starts_with("HTTP/1.1 400 Bad Request"), "{r_batch}");
        assert!(r_batch.contains("-32600"), "{r_batch}");

        // 2) JSON-RPC null ID -> 400 + -32600.
        let null_id = r#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#;
        let r_null = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                null_id.len(),
                null_id
            ),
        )
        .await;
        assert!(r_null.starts_with("HTTP/1.1 400 Bad Request"), "{r_null}");
        assert!(r_null.contains("-32600"), "{r_null}");

        // 3) Compressed Content-Encoding -> 415 Unsupported Media Type.
        let r_gzip = send_raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            r_gzip.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{r_gzip}"
        );

        // 4) Non-JSON Content-Type -> 415 Unsupported Media Type.
        let r_ct = send_raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            r_ct.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{r_ct}"
        );

        // 5) Oversized body (> max_body_bytes = 128) -> 413 Payload Too Large.
        let huge = "a".repeat(200);
        let r_big = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                huge.len(),
                huge
            ),
        )
        .await;
        assert!(
            r_big.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{r_big}"
        );

        // 6) Mcp-Session-Id in stateless_only_2026 mode -> 400 + -32020.
        let ok_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let r_sid = send_raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nMcp-Session-Id: legacy-sid\r\nContent-Length: {}\r\n\r\n{}",
                ok_body.len(),
                ok_body
            ),
        )
        .await;
        assert!(r_sid.starts_with("HTTP/1.1 400 Bad Request"), "{r_sid}");
        assert!(r_sid.contains("-32020"), "{r_sid}");

        // 7) DELETE in stateless_only_2026 mode -> 405 Method Not Allowed.
        let r_del = send_raw_http(addr, "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(
            r_del.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{r_del}"
        );

        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upstream_http_client_parses_live_chunked_sse_stream_responses() {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        // Minimal loopback responder emitting chunked `text/event-stream` responses with `:` keep-alives.
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let sec = HttpSecurityConfig::default();
                let req = read_http_request(&mut stream, &sec)
                    .await
                    .expect("parse req")
                    .expect("some req");
                let body: Value = serde_json::from_slice(&req.body).expect("json");
                let id = body["id"].as_u64().unwrap_or(1);
                let method = body["method"].as_str().unwrap_or("");
                let result = if method == "server/discover" {
                    json!({ "resultType": "complete", "capabilities": { "tools": {} } })
                } else {
                    json!({ "content": [{ "type": "text", "text": "from-chunked-sse" }], "isError": false })
                };
                let sse_part1 = ": keep-alive\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":50}}\n\n";
                let sse_part2 = format!(
                    "data: {}\n\n",
                    json!({ "jsonrpc": "2.0", "id": id, "result": result })
                );
                let mut wire = Vec::new();
                wire.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n",
                );
                wire.extend_from_slice(format!("{:x}\r\n", sse_part1.len()).as_bytes());
                wire.extend_from_slice(sse_part1.as_bytes());
                wire.extend_from_slice(b"\r\n");
                wire.extend_from_slice(format!("{:x}\r\n", sse_part2.len()).as_bytes());
                wire.extend_from_slice(sse_part2.as_bytes());
                wire.extend_from_slice(b"\r\n0\r\n\r\n");
                stream.write_all(&wire).await.expect("write sse");
                stream.flush().await.expect("flush sse");
            }
        });

        let up_cfg = HttpUpstreamConfig::from_loopback("srv-sse", addr, "/mcp");
        let client = UpstreamHttpClient::connect(up_cfg)
            .await
            .expect("connect chunked sse");
        assert_eq!(client.protocol_era(), ProtocolEra::Stateless2026_07_28);

        let call_res = client
            .call_tool("sse.tool".to_owned(), json!({ "k": "v" }), None)
            .await
            .expect("call chunked sse");
        assert_eq!(call_res["content"][0]["text"], "from-chunked-sse");

        server_task.await.expect("server done");
    }
}
