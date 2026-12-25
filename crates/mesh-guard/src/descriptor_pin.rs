//! Canonical MCP tool descriptor commitment, lockfile pinning, and multi-server registry
//! (Reference Monitor Invariants I1 and I2).
//!
//! Guarantees:
//! - **Invariant I1 (Canonical Interface Commitment):** Every discovered MCP tool descriptor
//!   (`name`, `title`, `description`, `inputSchema` including nested parameter descriptions,
//!   `outputSchema`, `annotations`, and `icons`) is recursively canonicalized, encoded to
//!   RFC 8949 / DAG-CBOR via [`sim_core::to_dag_cbor`], and hashed with domain-separated
//!   BLAKE3 ([`DOMAIN_MCP_TOOL_DESCRIPTOR`]). Any byte-level mutation — including a 1-character
//!   change inside a nested parameter description — yields a distinct [`Cid`] and immediately
//!   transitions the tool to [`ToolPinState::Quarantined`].
//! - **Invariant I2 (Total Conservatism on Omitted Annotations):** Omitted upstream
//!   [`ToolAnnotations`] hints resolve to the most restrictive top elements of the effect
//!   lattice (`read_only = false`, `destructive = true`, `idempotent = false`,
//!   `open_world = true`), with optional local [`AnnotationOverrides`] taking strict precedence
//!   over untrusted server hints.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sim_core::{Cid, blake3_cid, to_dag_cbor};

use crate::GuardError;

/// Domain separation prefix for deterministic BLAKE3 MCP tool descriptor CIDs.
pub const DOMAIN_MCP_TOOL_DESCRIPTOR: &[u8] = b"daemon-mesh/v1/mcp-tool-descriptor";

/// Current schema version for serialized [`McpLockfile`] documents.
pub const LOCKFILE_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted MCP tool name length in characters (MCP specification).
pub const MAX_TOOL_NAME_LEN: usize = 128;

/// Maximum permitted upstream server identifier length in characters.
pub const MAX_SERVER_ID_LEN: usize = 64;

/// Deterministic namespace separator used for multi-server qualified tool names.
pub const MULTI_SERVER_SEPARATOR: &str = "__";

fn default_input_schema() -> Value {
    json!({ "type": "object" })
}

/// Optional untrusted MCP `ToolAnnotations` hints reported by an upstream server in `tools/list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

impl ToolAnnotations {
    /// Resolve optional upstream hints into a total [`EffectiveAnnotations`] value obeying
    /// Invariant I2 (Total Conservatism):
    /// - omitted `read_only_hint` -> `false`
    /// - omitted `destructive_hint` -> `true`
    /// - omitted `idempotent_hint` -> `false`
    /// - omitted `open_world_hint` -> `true`
    #[must_use]
    pub const fn resolve_conservative(&self) -> EffectiveAnnotations {
        EffectiveAnnotations {
            read_only: match self.read_only_hint {
                Some(v) => v,
                None => false,
            },
            destructive: match self.destructive_hint {
                Some(v) => v,
                None => true,
            },
            idempotent: match self.idempotent_hint {
                Some(v) => v,
                None => false,
            },
            open_world: match self.open_world_hint {
                Some(v) => v,
                None => true,
            },
        }
    }

    /// Resolve conservatively and then apply optional local policy [`AnnotationOverrides`],
    /// allowing trusted local configuration to supersede untrusted server hints.
    #[must_use]
    pub fn resolve_with_overrides(
        &self,
        overrides: Option<&AnnotationOverrides>,
    ) -> EffectiveAnnotations {
        let base = self.resolve_conservative();
        match overrides {
            Some(ov) => base.apply_overrides(ov),
            None => base,
        }
    }
}

/// Local operator-authored overrides that supersede untrusted upstream [`ToolAnnotations`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnotationOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world: Option<bool>,
}

impl AnnotationOverrides {
    /// Returns `true` if no override fields are set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.read_only.is_none()
            && self.destructive.is_none()
            && self.idempotent.is_none()
            && self.open_world.is_none()
    }
}

/// Total, conservatively resolved effect annotations for a tool (Invariant I2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveAnnotations {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

impl Default for EffectiveAnnotations {
    /// Conservative top element of the effect lattice:
    /// non-read-only, destructive, non-idempotent, open-world.
    fn default() -> Self {
        Self {
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        }
    }
}

impl EffectiveAnnotations {
    /// Apply local operator [`AnnotationOverrides`] on top of these annotations.
    #[must_use]
    pub const fn apply_overrides(&self, overrides: &AnnotationOverrides) -> Self {
        Self {
            read_only: match overrides.read_only {
                Some(v) => v,
                None => self.read_only,
            },
            destructive: match overrides.destructive {
                Some(v) => v,
                None => self.destructive,
            },
            idempotent: match overrides.idempotent {
                Some(v) => v,
                None => self.idempotent,
            },
            open_world: match overrides.open_world {
                Some(v) => v,
                None => self.open_world,
            },
        }
    }
}

/// Canonical MCP tool descriptor discovered from an upstream server's `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_input_schema")]
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default)]
    pub annotations: ToolAnnotations,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub icons: Vec<Value>,
}

/// Internal canonical representation committed into DAG-CBOR + BLAKE3.
#[derive(Serialize)]
struct CanonicalToolDescriptor<'a> {
    name: &'a str,
    title: Option<&'a str>,
    description: &'a str,
    input_schema: Value,
    output_schema: Option<Value>,
    annotations: &'a ToolAnnotations,
    icons: Vec<Value>,
}

/// Validate an MCP tool name (`1..=128` ASCII characters in `[A-Za-z0-9_.-]`).
pub fn validate_tool_name(name: &str) -> Result<(), GuardError> {
    if name.is_empty() || name.len() > MAX_TOOL_NAME_LEN {
        return Err(GuardError::Protocol(format!(
            "invalid MCP tool name length ({}) for '{name}': must be 1..={MAX_TOOL_NAME_LEN}",
            name.len()
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(GuardError::Protocol(format!(
            "invalid MCP tool name '{name}': only [A-Za-z0-9_.-] characters are permitted"
        )));
    }
    Ok(())
}

/// Validate a stable local server identifier (`1..=64` ASCII characters in `[A-Za-z0-9_.-]`).
pub fn validate_server_id(server_id: &str) -> Result<(), GuardError> {
    if server_id.is_empty() || server_id.len() > MAX_SERVER_ID_LEN {
        return Err(GuardError::Protocol(format!(
            "invalid server_id length ({}) for '{server_id}': must be 1..={MAX_SERVER_ID_LEN}",
            server_id.len()
        )));
    }
    if !server_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(GuardError::Protocol(format!(
            "invalid server_id '{server_id}': only [A-Za-z0-9_.-] characters are permitted"
        )));
    }
    Ok(())
}

/// Validate a single MCP icon URI: must start with `https://` or `data:` and contain no
/// ASCII control characters or whitespace. For `https://`, embedded credentials (`user@host`)
/// in the authority are also rejected.
pub fn validate_icon_uri(uri: &str) -> Result<(), GuardError> {
    if uri
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(GuardError::Protocol(
            "invalid MCP icon URI: whitespace or control characters are forbidden".to_owned(),
        ));
    }
    if let Some(rest) = uri.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(GuardError::Protocol(
                "invalid MCP icon URI: empty https:// authority".to_owned(),
            ));
        }
        if authority.contains('@') {
            return Err(GuardError::Protocol(
                "invalid MCP icon URI: embedded credentials in authority are forbidden".to_owned(),
            ));
        }
        return Ok(());
    }
    if uri.starts_with("data:") {
        return Ok(());
    }
    Err(GuardError::Protocol(format!(
        "invalid MCP icon URI '{uri}': scheme must be 'https://' or 'data:'"
    )))
}

/// Recursively canonicalize a [`serde_json::Value`] so that all nested object maps are
/// constructed in deterministic lexicographical key order (via [`BTreeMap`]) while preserving
/// exact strings, arrays, numbers, booleans, and nulls.
#[must_use]
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), canonicalize_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        primitive => primitive.clone(),
    }
}

impl ToolDescriptor {
    /// Validate descriptor invariants: tool name syntax, JSON-object schemas, and icon URIs.
    pub fn validate(&self) -> Result<(), GuardError> {
        validate_tool_name(&self.name)?;
        if !self.input_schema.is_object() {
            return Err(GuardError::Protocol(format!(
                "tool '{}' inputSchema must be a JSON object",
                self.name
            )));
        }
        if let Some(ref output_schema) = self.output_schema
            && !output_schema.is_object()
        {
            return Err(GuardError::Protocol(format!(
                "tool '{}' outputSchema must be a JSON object when present",
                self.name
            )));
        }
        self.validate_icons()?;
        Ok(())
    }

    /// Validate all icon URIs attached to this descriptor (`https://` or `data:` only).
    pub fn validate_icons(&self) -> Result<(), GuardError> {
        for (idx, icon) in self.icons.iter().enumerate() {
            match icon {
                Value::String(uri) => validate_icon_uri(uri)?,
                Value::Object(obj) => {
                    let mut checked_any = false;
                    for field in ["src", "uri", "url"] {
                        if let Some(val) = obj.get(field) {
                            let Some(uri) = val.as_str() else {
                                return Err(GuardError::Protocol(format!(
                                    "tool '{}' icons[{idx}].{field} must be a string",
                                    self.name
                                )));
                            };
                            validate_icon_uri(uri)?;
                            checked_any = true;
                        }
                    }
                    if !checked_any {
                        return Err(GuardError::Protocol(format!(
                            "tool '{}' icons[{idx}] object missing 'src'/'uri'/'url' field",
                            self.name
                        )));
                    }
                }
                _ => {
                    return Err(GuardError::Protocol(format!(
                        "tool '{}' icons[{idx}] must be a URI string or object",
                        self.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Compute the deterministic BLAKE3 commitment CID over the full canonical descriptor
    /// (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `icons`).
    pub fn canonical_cid(&self) -> Result<Cid, GuardError> {
        let canonical = CanonicalToolDescriptor {
            name: &self.name,
            title: self.title.as_deref(),
            description: &self.description,
            input_schema: canonicalize_json_value(&self.input_schema),
            output_schema: self.output_schema.as_ref().map(canonicalize_json_value),
            annotations: &self.annotations,
            icons: self.icons.iter().map(canonicalize_json_value).collect(),
        };
        let cbor = to_dag_cbor(&canonical)?;
        Ok(blake3_cid(DOMAIN_MCP_TOOL_DESCRIPTOR, &cbor))
    }
}

/// Pinned lockfile entry for a single `(server_id, tool_name)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedToolEntry {
    pub interface_cid_hex: String,
    pub effective_annotations: EffectiveAnnotations,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation_overrides: Option<AnnotationOverrides>,
}

impl PinnedToolEntry {
    /// Parse `interface_cid_hex` into a 32-byte [`Cid`].
    pub fn interface_cid(&self) -> Result<Cid, GuardError> {
        Cid::from_hex(&self.interface_cid_hex).map_err(|e| {
            GuardError::Protocol(format!(
                "invalid lockfile interfaceCidHex '{}': {e}",
                self.interface_cid_hex
            ))
        })
    }
}

/// Verification and quarantine state for a registered MCP tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolPinState {
    /// Tool descriptor commitment matches the active lockfile (or first-seen session pin).
    Verified {
        interface_cid: Cid,
        descriptor: Box<ToolDescriptor>,
        effective_annotations: EffectiveAnnotations,
    },
    /// Tool is quarantined due to digest mismatch, mid-session mutation, or fail-closed unpinned policy.
    Quarantined {
        reason: String,
        observed_cid: Option<Cid>,
        expected_cid: Option<Cid>,
    },
}

impl ToolPinState {
    /// Returns `true` iff this tool is verified and eligible for policy evaluation.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    /// Returns `true` iff this tool is quarantined.
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        matches!(self, Self::Quarantined { .. })
    }

    /// Return the observed or verified interface CID, if known.
    #[must_use]
    pub const fn interface_cid(&self) -> Option<Cid> {
        match self {
            Self::Verified { interface_cid, .. } => Some(*interface_cid),
            Self::Quarantined { observed_cid, .. } => *observed_cid,
        }
    }

    /// Return effective annotations, falling back to conservative top defaults when quarantined.
    #[must_use]
    pub fn effective_annotations(&self) -> EffectiveAnnotations {
        match self {
            Self::Verified {
                effective_annotations,
                ..
            } => *effective_annotations,
            Self::Quarantined { .. } => EffectiveAnnotations::default(),
        }
    }
}

/// Deterministic lockfile pinning upstream MCP tool descriptors by `(server_id, tool_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpLockfile {
    pub schema_version: u32,
    pub servers: BTreeMap<String, BTreeMap<String, PinnedToolEntry>>,
}

impl Default for McpLockfile {
    fn default() -> Self {
        Self::new()
    }
}

impl McpLockfile {
    /// Create an empty [`McpLockfile`] at [`LOCKFILE_SCHEMA_VERSION`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schema_version: LOCKFILE_SCHEMA_VERSION,
            servers: BTreeMap::new(),
        }
    }

    /// Construct a lockfile pinning every discovered [`ToolDescriptor`] under `server_id`.
    pub fn from_discovered(server_id: &str, tools: &[ToolDescriptor]) -> Result<Self, GuardError> {
        let mut lockfile = Self::new();
        lockfile.upsert_discovered(server_id, tools)?;
        Ok(lockfile)
    }

    /// Pin all discovered tools for `server_id`, rejecting invalid or duplicate tool names.
    pub fn upsert_discovered(
        &mut self,
        server_id: &str,
        tools: &[ToolDescriptor],
    ) -> Result<(), GuardError> {
        validate_server_id(server_id)?;
        let mut entries = BTreeMap::new();
        for tool in tools {
            tool.validate()?;
            let cid = tool.canonical_cid()?;
            let entry = PinnedToolEntry {
                interface_cid_hex: cid.to_hex(),
                effective_annotations: tool.annotations.resolve_conservative(),
                annotation_overrides: None,
            };
            if entries.insert(tool.name.clone(), entry).is_some() {
                return Err(GuardError::Protocol(format!(
                    "duplicate tool name '{}' discovered for server '{server_id}'",
                    tool.name
                )));
            }
        }
        self.servers.insert(server_id.to_owned(), entries);
        Ok(())
    }

    /// Look up the pinned entry for `(server_id, tool_name)`.
    #[must_use]
    pub fn get_entry(&self, server_id: &str, tool_name: &str) -> Option<&PinnedToolEntry> {
        self.servers
            .get(server_id)
            .and_then(|tools| tools.get(tool_name))
    }

    /// Validate structural integrity of the lockfile (schema version, identifiers, CIDs).
    pub fn validate(&self) -> Result<(), GuardError> {
        if self.schema_version != LOCKFILE_SCHEMA_VERSION {
            return Err(GuardError::Protocol(format!(
                "unsupported MCP lockfile schemaVersion {} (expected {LOCKFILE_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for (server_id, tools) in &self.servers {
            validate_server_id(server_id)?;
            for (tool_name, entry) in tools {
                validate_tool_name(tool_name)?;
                let _ = entry.interface_cid()?;
            }
        }
        Ok(())
    }

    /// Load and validate an [`McpLockfile`] from a JSON file path (fail-closed on invalid schema).
    pub fn load_from_path(path: &Path) -> Result<Self, GuardError> {
        let contents = fs::read_to_string(path)?;
        let lockfile: Self = serde_json::from_str(&contents)?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Save this [`McpLockfile`] as deterministic pretty-printed JSON with a trailing newline.
    pub fn save_to_path(&self, path: &Path) -> Result<(), GuardError> {
        self.validate()?;
        let mut pretty = serde_json::to_string_pretty(self)?;
        pretty.push('\n');
        fs::write(path, pretty)?;
        Ok(())
    }
}

/// Naming discipline for downstream-exposed tool names in [`DescriptorRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolNamingMode {
    /// Single-server passthrough mode: keeps raw `tool_name` unless an optional prefix is set.
    SingleServer { prefix: Option<String> },
    /// Multi-server aggregation mode: deterministically namespaces `<server_id>__<tool_name>`.
    MultiServer,
}

/// Active registry record for a tool mapped by its deterministic downstream qualified name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredTool {
    pub qualified_name: String,
    pub server_id: String,
    pub upstream_name: String,
    pub state: ToolPinState,
}

/// Structured summary returned by [`DescriptorRegistry::reconcile_tools`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub server_id: String,
    pub verified: Vec<String>,
    pub quarantined: BTreeMap<String, String>,
    pub removed: Vec<String>,
}

/// Deterministic registry tracking tool commitments across 1 or N upstream MCP servers.
#[derive(Debug, Clone)]
pub struct DescriptorRegistry {
    naming_mode: ToolNamingMode,
    /// Active tools keyed by deterministic downstream `qualified_name`.
    tools: BTreeMap<String, RegisteredTool>,
    /// First-observed runtime commitments per `(server_id, upstream_name)` for mid-session
    /// mutation detection even when operating without a static lockfile.
    session_pins: BTreeMap<(String, String), Cid>,
}

impl DescriptorRegistry {
    /// Construct a registry for single-server passthrough mode (no prefix).
    #[must_use]
    pub const fn single_server() -> Self {
        Self {
            naming_mode: ToolNamingMode::SingleServer { prefix: None },
            tools: BTreeMap::new(),
            session_pins: BTreeMap::new(),
        }
    }

    /// Construct a registry for single-server mode with an optional deterministic prefix
    /// formatted as `<prefix>__<tool_name>`.
    pub fn single_server_with_prefix(prefix: impl Into<String>) -> Result<Self, GuardError> {
        let prefix_str = prefix.into();
        validate_server_id(&prefix_str)?;
        Ok(Self {
            naming_mode: ToolNamingMode::SingleServer {
                prefix: Some(prefix_str),
            },
            tools: BTreeMap::new(),
            session_pins: BTreeMap::new(),
        })
    }

    /// Construct a registry for multi-server mode (`<server_id>__<tool_name>`).
    #[must_use]
    pub const fn multi_server() -> Self {
        Self {
            naming_mode: ToolNamingMode::MultiServer,
            tools: BTreeMap::new(),
            session_pins: BTreeMap::new(),
        }
    }

    /// Compute the deterministic downstream qualified name for `(server_id, upstream_name)`.
    #[must_use]
    pub fn qualify_name(&self, server_id: &str, upstream_name: &str) -> String {
        match &self.naming_mode {
            ToolNamingMode::SingleServer { prefix: None } => upstream_name.to_owned(),
            ToolNamingMode::SingleServer {
                prefix: Some(prefix),
            } => format!("{prefix}{MULTI_SERVER_SEPARATOR}{upstream_name}"),
            ToolNamingMode::MultiServer => {
                format!("{server_id}{MULTI_SERVER_SEPARATOR}{upstream_name}")
            }
        }
    }

    /// Reconcile a full `tools/list` snapshot for `server_id` (both at initial discovery and
    /// upon `notifications/tools/list_changed`).
    ///
    /// - Validates `server_id`, every tool descriptor name/schema/icons, and checks for
    ///   intra-server duplicates or cross-server qualified-name collisions (returning
    ///   [`GuardError::Protocol`] without mutating state on collision or malformed names).
    /// - Computes [`ToolDescriptor::canonical_cid`] for every discovered tool.
    /// - Quarantines any tool whose digest mismatches `lockfile`, any unpinned tool when
    ///   `fail_closed_on_unpinned == true`, or any tool whose descriptor mutated relative to
    ///   its first-observed commitment in this session.
    pub fn reconcile_tools(
        &mut self,
        server_id: &str,
        discovered: Vec<ToolDescriptor>,
        lockfile: Option<&McpLockfile>,
        fail_closed_on_unpinned: bool,
    ) -> Result<ReconcileReport, GuardError> {
        validate_server_id(server_id)?;
        if let Some(lf) = lockfile {
            lf.validate()?;
        }

        // Pre-validate all descriptors and detect intra-server duplicates and cross-server
        // qualified-name collisions BEFORE mutating registry state.
        let mut staged: BTreeMap<String, RegisteredTool> = BTreeMap::new();
        let mut new_session_pins: BTreeMap<(String, String), Cid> = BTreeMap::new();
        let mut verified = Vec::new();
        let mut quarantined = BTreeMap::new();

        for descriptor in discovered {
            descriptor.validate()?;
            let qualified_name = self.qualify_name(server_id, &descriptor.name);
            validate_tool_name(&qualified_name)?;

            if staged.contains_key(&qualified_name) {
                return Err(GuardError::Protocol(format!(
                    "duplicate qualified tool name '{qualified_name}' discovered for server '{server_id}'"
                )));
            }
            if let Some(existing) = self.tools.get(&qualified_name)
                && existing.server_id != server_id
            {
                return Err(GuardError::Protocol(format!(
                    "qualified tool name collision on '{qualified_name}' between server '{}' and server '{server_id}'",
                    existing.server_id
                )));
            }

            let observed_cid = descriptor.canonical_cid()?;
            let pin_key = (server_id.to_owned(), descriptor.name.clone());

            let state = match lockfile.and_then(|lf| lf.get_entry(server_id, &descriptor.name)) {
                Some(pinned) => {
                    let expected_cid = pinned.interface_cid()?;
                    if observed_cid == expected_cid {
                        let effective_annotations = descriptor
                            .annotations
                            .resolve_with_overrides(pinned.annotation_overrides.as_ref());
                        verified.push(qualified_name.clone());
                        ToolPinState::Verified {
                            interface_cid: observed_cid,
                            descriptor: Box::new(descriptor.clone()),
                            effective_annotations,
                        }
                    } else {
                        let reason = format!(
                            "descriptor commitment mismatch for '{server_id}/{}': expected {expected_cid}, observed {observed_cid}",
                            descriptor.name
                        );
                        quarantined.insert(qualified_name.clone(), reason.clone());
                        ToolPinState::Quarantined {
                            reason,
                            observed_cid: Some(observed_cid),
                            expected_cid: Some(expected_cid),
                        }
                    }
                }
                None => {
                    if fail_closed_on_unpinned {
                        let reason = format!(
                            "unpinned tool '{server_id}/{}' quarantined under fail-closed lockfile policy",
                            descriptor.name
                        );
                        quarantined.insert(qualified_name.clone(), reason.clone());
                        ToolPinState::Quarantined {
                            reason,
                            observed_cid: Some(observed_cid),
                            expected_cid: None,
                        }
                    } else if let Some(&session_cid) = self.session_pins.get(&pin_key)
                        && session_cid != observed_cid
                    {
                        let reason = format!(
                            "mid-session descriptor mutation for '{server_id}/{}': initial {session_cid}, observed {observed_cid}",
                            descriptor.name
                        );
                        quarantined.insert(qualified_name.clone(), reason.clone());
                        ToolPinState::Quarantined {
                            reason,
                            observed_cid: Some(observed_cid),
                            expected_cid: Some(session_cid),
                        }
                    } else {
                        new_session_pins.insert(pin_key, observed_cid);
                        let effective_annotations = descriptor.annotations.resolve_conservative();
                        verified.push(qualified_name.clone());
                        ToolPinState::Verified {
                            interface_cid: observed_cid,
                            descriptor: Box::new(descriptor.clone()),
                            effective_annotations,
                        }
                    }
                }
            };

            staged.insert(
                qualified_name.clone(),
                RegisteredTool {
                    qualified_name,
                    server_id: server_id.to_owned(),
                    upstream_name: descriptor.name,
                    state,
                },
            );
        }

        // Identify tools previously belonging to `server_id` that are absent from the new snapshot.
        let staged_names: BTreeSet<&str> = staged.keys().map(String::as_str).collect();
        let mut removed: Vec<String> = self
            .tools
            .iter()
            .filter(|(qname, reg)| {
                reg.server_id == server_id && !staged_names.contains(qname.as_str())
            })
            .map(|(qname, _)| qname.clone())
            .collect();
        removed.sort();

        for qname in &removed {
            self.tools.remove(qname);
        }
        for (qname, reg) in staged {
            self.tools.insert(qname, reg);
        }
        for (pin_key, cid) in new_session_pins {
            self.session_pins.entry(pin_key).or_insert(cid);
        }

        verified.sort();

        Ok(ReconcileReport {
            server_id: server_id.to_owned(),
            verified,
            quarantined,
            removed,
        })
    }

    /// Look up any registered tool (verified or quarantined) by its downstream qualified name.
    #[must_use]
    pub fn get(&self, qualified_name: &str) -> Option<&RegisteredTool> {
        self.tools.get(qualified_name)
    }

    /// Look up a verified tool by qualified name, failing closed if unknown or quarantined.
    pub fn get_verified(
        &self,
        qualified_name: &str,
    ) -> Result<(&RegisteredTool, Cid, &ToolDescriptor, EffectiveAnnotations), GuardError> {
        let Some(reg) = self.tools.get(qualified_name) else {
            return Err(GuardError::UnknownTool(qualified_name.to_owned()));
        };
        match &reg.state {
            ToolPinState::Verified {
                interface_cid,
                descriptor,
                effective_annotations,
            } => Ok((reg, *interface_cid, descriptor, *effective_annotations)),
            ToolPinState::Quarantined { reason, .. } => Err(GuardError::Protocol(format!(
                "tool '{qualified_name}' is quarantined: {reason}"
            ))),
        }
    }

    /// Return all registered tools in deterministic sorted order by qualified name.
    #[must_use]
    pub const fn all_tools(&self) -> &BTreeMap<String, RegisteredTool> {
        &self.tools
    }

    /// Produce deterministic, sorted MCP `tools/list` descriptors for verified tools only,
    /// rewriting each descriptor's `name` to its downstream `qualified_name`.
    #[must_use]
    pub fn list_verified_descriptors(&self) -> Vec<ToolDescriptor> {
        let mut out = Vec::new();
        for (qualified_name, reg) in &self.tools {
            if let ToolPinState::Verified { descriptor, .. } = &reg.state {
                let mut exposed = descriptor.as_ref().clone();
                exposed.name.clone_from(qualified_name);
                out.push(exposed);
            }
        }
        out
    }

    /// Count currently verified tools across all registered servers.
    #[must_use]
    pub fn verified_count(&self) -> usize {
        self.tools
            .values()
            .filter(|t| t.state.is_verified())
            .count()
    }

    /// Count currently quarantined tools across all registered servers.
    #[must_use]
    pub fn quarantined_count(&self) -> usize {
        self.tools
            .values()
            .filter(|t| t.state.is_quarantined())
            .count()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;

    use super::*;

    fn sample_descriptor(name: &str, param_desc: &str) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_owned(),
            title: Some("Read File".to_owned()),
            description: "Reads a UTF-8 file from the workspace.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": param_desc
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["utf-8", "ascii"]
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string" }
                },
                "required": ["content"]
            })),
            annotations: ToolAnnotations {
                title: Some("Workspace Reader".to_owned()),
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            },
            icons: vec![json!({ "src": "https://example.com/icon.svg" })],
        }
    }

    #[test]
    fn canonical_cid_is_invariant_to_json_key_order() {
        let mut a = sample_descriptor("read_file", "Path relative to repo root");
        let mut b = sample_descriptor("read_file", "Path relative to repo root");

        // Construct identical inputSchema with reversed insertion order.
        let mut props_a = Map::new();
        props_a.insert(
            "alpha".to_owned(),
            json!({ "type": "string", "minLength": 1 }),
        );
        props_a.insert(
            "zeta".to_owned(),
            json!({ "maximum": 10, "type": "integer" }),
        );
        a.input_schema = Value::Object({
            let mut m = Map::new();
            m.insert("properties".to_owned(), Value::Object(props_a));
            m.insert("type".to_owned(), json!("object"));
            m
        });

        let mut props_b = Map::new();
        props_b.insert(
            "zeta".to_owned(),
            json!({ "type": "integer", "maximum": 10 }),
        );
        props_b.insert(
            "alpha".to_owned(),
            json!({ "minLength": 1, "type": "string" }),
        );
        b.input_schema = Value::Object({
            let mut m = Map::new();
            m.insert("type".to_owned(), json!("object"));
            m.insert("properties".to_owned(), Value::Object(props_b));
            m
        });

        let cid_a = a.canonical_cid().expect("cid a");
        let cid_b = b.canonical_cid().expect("cid b");
        assert_eq!(cid_a, cid_b);
    }

    #[test]
    fn single_char_mutation_in_nested_param_description_changes_cid_and_quarantines() {
        let original = sample_descriptor("read_file", "Path relative to repo root.");
        let mutated = sample_descriptor("read_file", "Path relative to repo root!");

        let cid_orig = original.canonical_cid().expect("orig cid");
        let cid_mut = mutated.canonical_cid().expect("mut cid");
        assert_ne!(cid_orig, cid_mut);

        let lockfile = McpLockfile::from_discovered("fs", std::slice::from_ref(&original))
            .expect("build lockfile");

        let mut registry = DescriptorRegistry::single_server();
        let report_ok = registry
            .reconcile_tools("fs", vec![original], Some(&lockfile), true)
            .expect("initial reconcile");
        assert_eq!(report_ok.verified, vec!["read_file".to_owned()]);
        assert!(report_ok.quarantined.is_empty());
        assert!(registry.get_verified("read_file").is_ok());

        // Mid-session `notifications/tools/list_changed` delivers mutated descriptor.
        let report_drift = registry
            .reconcile_tools("fs", vec![mutated], Some(&lockfile), true)
            .expect("reconcile drift");
        assert!(report_drift.verified.is_empty());
        assert!(report_drift.quarantined.contains_key("read_file"));
        assert_eq!(registry.verified_count(), 0);
        assert_eq!(registry.quarantined_count(), 1);
        assert!(registry.list_verified_descriptors().is_empty());

        let reg = registry.get("read_file").expect("registered entry");
        match &reg.state {
            ToolPinState::Quarantined {
                observed_cid,
                expected_cid,
                ..
            } => {
                assert_eq!(*observed_cid, Some(cid_mut));
                assert_eq!(*expected_cid, Some(cid_orig));
            }
            ToolPinState::Verified { .. } => panic!("mutated tool must be quarantined"),
        }
        assert!(registry.get_verified("read_file").is_err());
    }

    #[test]
    fn mid_session_mutation_without_lockfile_quarantines_against_initial_pin() {
        let original = sample_descriptor("read_file", "Original description");
        let mutated = sample_descriptor("read_file", "Modified description");

        let mut registry = DescriptorRegistry::single_server();
        let first = registry
            .reconcile_tools("fs", vec![original], None, false)
            .expect("first discovery");
        assert_eq!(first.verified, vec!["read_file".to_owned()]);

        let second = registry
            .reconcile_tools("fs", vec![mutated], None, false)
            .expect("second discovery");
        assert!(second.verified.is_empty());
        assert!(second.quarantined.contains_key("read_file"));
    }

    #[test]
    fn unpinned_tool_quarantined_under_fail_closed_mode() {
        let tool = sample_descriptor("delete_file", "File path to delete");
        let lockfile = McpLockfile::new();

        let mut registry = DescriptorRegistry::single_server();
        let report = registry
            .reconcile_tools("fs", vec![tool], Some(&lockfile), true)
            .expect("reconcile");
        assert!(report.verified.is_empty());
        assert!(report.quarantined.contains_key("delete_file"));
        assert!(registry.get_verified("delete_file").is_err());
    }

    #[test]
    fn omitted_annotations_resolve_to_conservative_top_and_overrides_apply() {
        let omitted = ToolAnnotations::default();
        let eff = omitted.resolve_conservative();
        assert_eq!(
            eff,
            EffectiveAnnotations {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: true,
            }
        );

        // Even if server claims readOnlyHint=true while omitting destructiveHint,
        // conservative resolution keeps destructive=true until explicitly set or overridden.
        let partial = ToolAnnotations {
            read_only_hint: Some(true),
            ..ToolAnnotations::default()
        };
        let eff_partial = partial.resolve_conservative();
        assert!(eff_partial.read_only);
        assert!(eff_partial.destructive);
        assert!(!eff_partial.idempotent);
        assert!(eff_partial.open_world);

        // Local policy overrides supersede untrusted server hints.
        let overrides = AnnotationOverrides {
            read_only: Some(false),
            destructive: Some(true),
            idempotent: None,
            open_world: Some(false),
        };
        let overridden = ToolAnnotations {
            read_only_hint: Some(true),
            destructive_hint: Some(false),
            idempotent_hint: Some(true),
            open_world_hint: Some(true),
            title: None,
        }
        .resolve_with_overrides(Some(&overrides));
        assert_eq!(
            overridden,
            EffectiveAnnotations {
                read_only: false,
                destructive: true,
                idempotent: true,
                open_world: false,
            }
        );
    }

    #[test]
    fn multi_server_prefixing_sorted_listing_and_collision_rejection() {
        let mut registry = DescriptorRegistry::multi_server();
        let git_tool = sample_descriptor("status", "Repository path");
        let fs_tool = sample_descriptor("list_dir", "Directory path");

        let r1 = registry
            .reconcile_tools("git", vec![git_tool], None, false)
            .expect("git reconcile");
        let r2 = registry
            .reconcile_tools("fs", vec![fs_tool], None, false)
            .expect("fs reconcile");
        assert_eq!(r1.verified, vec!["git__status".to_owned()]);
        assert_eq!(r2.verified, vec!["fs__list_dir".to_owned()]);

        // Deterministic sorted listing: "fs__list_dir" < "git__status".
        let listed: Vec<String> = registry
            .list_verified_descriptors()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(
            listed,
            vec!["fs__list_dir".to_owned(), "git__status".to_owned()]
        );

        // Collision check: server "a" with tool "b__c" collides with server "a__b" with tool "c".
        registry
            .reconcile_tools("a", vec![sample_descriptor("b__c", "p")], None, false)
            .expect("register a__b__c");
        let collision =
            registry.reconcile_tools("a__b", vec![sample_descriptor("c", "p")], None, false);
        assert!(matches!(collision, Err(GuardError::Protocol(_))));
        // Original registration remains intact after rejected collision.
        assert_eq!(registry.get("a__b__c").unwrap().server_id, "a");
    }

    #[test]
    fn tool_name_and_icon_uri_validation() {
        assert!(validate_tool_name("valid.tool_name-1").is_ok());
        assert!(validate_tool_name("").is_err());
        assert!(validate_tool_name(&"a".repeat(MAX_TOOL_NAME_LEN + 1)).is_err());
        assert!(validate_tool_name("bad tool").is_err());
        assert!(validate_tool_name("bad/tool").is_err());

        assert!(validate_icon_uri("https://cdn.example.com/icon.png").is_ok());
        assert!(validate_icon_uri("data:image/svg+xml;base64,PHN2Zz4=").is_ok());
        assert!(validate_icon_uri("http://insecure.example.com/icon.png").is_err());
        assert!(validate_icon_uri("file:///etc/passwd").is_err());
        assert!(validate_icon_uri("https://user:pass@example.com/icon.png").is_err());
    }

    #[test]
    fn lockfile_round_trip_and_override_application() {
        let mut tool = sample_descriptor("transfer", "Destination account");
        tool.annotations = ToolAnnotations {
            title: None,
            read_only_hint: Some(true),
            destructive_hint: Some(false),
            idempotent_hint: Some(true),
            open_world_hint: Some(false),
        };
        let mut lockfile = McpLockfile::from_discovered("payments", std::slice::from_ref(&tool))
            .expect("from_discovered");
        lockfile
            .servers
            .get_mut("payments")
            .unwrap()
            .get_mut("transfer")
            .unwrap()
            .annotation_overrides = Some(AnnotationOverrides {
            read_only: Some(false),
            destructive: Some(true),
            idempotent: Some(false),
            open_world: Some(true),
        });

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("daemon_mesh_lockfile_test_{nonce}.json"));
        lockfile.save_to_path(&path).expect("save lockfile");
        let loaded = McpLockfile::load_from_path(&path).expect("load lockfile");
        let _ = fs::remove_file(&path);
        assert_eq!(lockfile, loaded);

        let mut registry = DescriptorRegistry::single_server();
        registry
            .reconcile_tools("payments", vec![tool], Some(&loaded), true)
            .expect("reconcile");
        let (_, _, _, eff) = registry.get_verified("transfer").expect("verified");
        assert_eq!(
            eff,
            EffectiveAnnotations {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: true,
            }
        );
    }
}
