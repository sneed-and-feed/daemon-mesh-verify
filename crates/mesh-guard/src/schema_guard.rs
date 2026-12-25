//! Bounded JSON Schema (Draft-07 & 2020-12) validation and lossless structural argument
//! projection into policy context fields (Reference Monitor Invariants I2 and I3).
//!
//! Guarantees:
//! - **Bounded Validation:** Schema definition checks and instance validation enforce strict
//!   depth ([`SchemaLimits::max_depth`]) and node-visit ([`SchemaLimits::max_nodes`]) caps.
//! - **Fail-Closed Reference Hygiene:** Any `$ref` pointing to an external scheme (`http:`,
//!   `https:`, `file:`, `ftp:`, etc.) or non-local target is rejected with
//!   [`SchemaGuardError::ExternalRefForbidden`]. Only local `#/$defs/...` and
//!   `#/definitions/...` pointers are resolved, strictly within depth and cycle bounds.
//! - **Lossless Structural Projection:** [`project_arguments_for_policy`] flattens nested JSON
//!   objects and arrays into deterministic dotted leaf paths (`arg_keys`), bounded canonical
//!   `dotted.path=value` scalar bindings (`arg_values`), lexically normalized paths (`arg_paths`),
//!   lowercased URI hosts (`arg_hosts`), exact integer extrema (`arg_min_int`, `arg_max_int`),
//!   and monetary amount (`amount_cents`) — never collapsing nested structures into lossy
//!   `*_present` booleans.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::GuardError;

/// Exact IEEE-754 integer precision ceiling (`2^53 - 1`) for floating-point numbers representing
/// whole integers in JSON Schema `integer` type checks.
const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_991.0;

/// Supported network URI schemes scanned for host extraction during argument projection.
const URI_SCHEMES: &[&str] = &["https://", "http://", "wss://", "ws://", "ssh://", "ftp://"];

/// Leaf key names treated as filesystem path carriers during argument projection when holding
/// non-URI string values.
const PATH_LIKE_KEYS: &[&str] = &[
    "path",
    "filepath",
    "file_path",
    "file",
    "filename",
    "file_name",
    "dir",
    "dirpath",
    "dir_path",
    "directory",
    "folder",
    "root",
    "cwd",
    "workdir",
    "work_dir",
    "target_path",
    "source_path",
    "src_path",
    "dst_path",
    "dest_path",
    "destination",
    "src",
    "dst",
    "input_path",
    "output_path",
];

/// Resource bounds protecting schema definition inspection, instance validation, and policy
/// argument projection against excessive recursion or fan-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_projection_entries: usize,
    pub max_string_value_bytes: usize,
}

impl Default for SchemaLimits {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_nodes: 512,
            max_projection_entries: 64,
            max_string_value_bytes: 256,
        }
    }
}

/// Errors produced by bounded JSON Schema definition checks and instance validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaGuardError {
    #[error("schema depth limit ({max_depth}) exceeded at '{path}'")]
    MaxDepthExceeded { path: String, max_depth: usize },
    #[error("schema node budget ({max_nodes}) exceeded at '{path}'")]
    MaxNodesExceeded { path: String, max_nodes: usize },
    #[error("external or non-local $ref '{reference}' is forbidden at '{path}'")]
    ExternalRefForbidden { path: String, reference: String },
    #[error("unresolvable local $ref '{reference}' at '{path}'")]
    UnresolvedRef { path: String, reference: String },
    #[error("cyclic local $ref '{reference}' detected at '{path}'")]
    CyclicRef { path: String, reference: String },
    #[error("invalid JSON Schema definition at '{path}': {reason}")]
    InvalidSchema { path: String, reason: String },
    #[error("non-finite floating-point value at '{path}'")]
    NonFiniteNumber { path: String },
    #[error("schema validation failed at '{path}': {reason}")]
    ValidationFailed { path: String, reason: String },
    #[error("argument projection truncated (fail-closed): {reason}")]
    ProjectionTruncated { reason: String },
}

impl SchemaGuardError {
    /// Returns `true` when this error is a normal schema non-match rather than a structural,
    /// security, or resource-budget violation that must propagate fail-closed out of combinators.
    #[must_use]
    const fn is_recoverable_mismatch(&self) -> bool {
        matches!(self, Self::ValidationFailed { .. })
    }
}

impl From<SchemaGuardError> for GuardError {
    fn from(err: SchemaGuardError) -> Self {
        Self::Protocol(err.to_string())
    }
}

/// Lossless structural projection of tool call JSON arguments into `AppPolicyContext`-aligned
/// fields for deterministic Cedar 4.15 policy evaluation (Invariant I3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedArgs {
    pub amount_cents: i64,
    pub arg_paths: Vec<String>,
    pub arg_hosts: Vec<String>,
    pub arg_keys: Vec<String>,
    pub arg_values: Vec<String>,
    pub arg_min_int: i64,
    pub arg_max_int: i64,
    #[serde(default)]
    pub truncated: bool,
}

impl ProjectedArgs {
    /// Populate the structural argument projection fields and `amount_cents` on an
    /// [`mesh_iroh::AppPolicyContext`], leaving identity, capability lattice, oracle,
    /// and session accounting fields untouched.
    pub fn apply_to_context(&self, ctx: &mut mesh_iroh::AppPolicyContext) {
        ctx.amount_cents = self.amount_cents;
        ctx.arg_paths = self.arg_paths.clone();
        ctx.arg_hosts = self.arg_hosts.clone();
        ctx.arg_keys = self.arg_keys.clone();
        ctx.arg_values = self.arg_values.clone();
        ctx.arg_min_int = self.arg_min_int;
        ctx.arg_max_int = self.arg_max_int;
    }
}

#[derive(Debug, Clone, Copy)]
enum JsonNum {
    Int(i128),
    Float(f64),
}

impl JsonNum {
    fn from_number(n: &Number, path: &str) -> Result<Self, SchemaGuardError> {
        if let Some(i) = n.as_i64() {
            Ok(Self::Int(i128::from(i)))
        } else if let Some(u) = n.as_u64() {
            Ok(Self::Int(i128::from(u)))
        } else if let Some(f) = n.as_f64() {
            if !f.is_finite() {
                return Err(SchemaGuardError::NonFiniteNumber {
                    path: path.to_owned(),
                });
            }
            Ok(Self::Float(f))
        } else {
            Err(SchemaGuardError::NonFiniteNumber {
                path: path.to_owned(),
            })
        }
    }

    fn cmp_num(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a.cmp(&b),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(&b),
            (Self::Int(a), Self::Float(b)) => compare_i128_f64(a, b),
            (Self::Float(a), Self::Int(b)) => compare_i128_f64(b, a).reverse(),
        }
    }
}

fn compare_i128_f64(a: i128, b: f64) -> Ordering {
    if b < (i128::MIN as f64) {
        return Ordering::Greater;
    }
    if b >= 170_141_183_460_469_231_731_687_303_715_884_105_728.0 {
        return Ordering::Less;
    }
    let truncated = b.trunc() as i128;
    match a.cmp(&truncated) {
        Ordering::Equal => {
            let frac = b.fract();
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        non_eq => non_eq,
    }
}

fn is_exact_json_integer(n: &Number, path: &str) -> Result<bool, SchemaGuardError> {
    if n.is_i64() || n.is_u64() {
        return Ok(true);
    }
    let Some(f) = n.as_f64() else {
        return Err(SchemaGuardError::NonFiniteNumber {
            path: path.to_owned(),
        });
    };
    if !f.is_finite() {
        return Err(SchemaGuardError::NonFiniteNumber {
            path: path.to_owned(),
        });
    }
    Ok(f.fract() == 0.0 && f.abs() <= MAX_EXACT_F64_INT)
}

fn json_schema_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            match (JsonNum::from_number(x, "$"), JsonNum::from_number(y, "$")) {
                (Ok(nx), Ok(ny)) => nx.cmp_num(ny) == Ordering::Equal,
                _ => false,
            }
        }
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| json_schema_eq(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_schema_eq(xv, yv)))
        }
        _ => false,
    }
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn unescape_json_pointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// Resolve a strictly local `#/$defs/...` or `#/definitions/...` JSON Pointer against `root`.
fn resolve_local_ref<'a>(
    root: &'a Value,
    reference: &str,
    path: &str,
) -> Result<&'a Value, SchemaGuardError> {
    if reference == "#" {
        return Err(SchemaGuardError::CyclicRef {
            path: path.to_owned(),
            reference: reference.to_owned(),
        });
    }
    let tail = if let Some(rest) = reference.strip_prefix("#/$defs/") {
        ("$defs", rest)
    } else if let Some(rest) = reference.strip_prefix("#/definitions/") {
        ("definitions", rest)
    } else {
        return Err(SchemaGuardError::ExternalRefForbidden {
            path: path.to_owned(),
            reference: reference.to_owned(),
        });
    };

    if tail.1.is_empty() {
        return Err(SchemaGuardError::UnresolvedRef {
            path: path.to_owned(),
            reference: reference.to_owned(),
        });
    }

    let mut cur = root
        .get(tail.0)
        .ok_or_else(|| SchemaGuardError::UnresolvedRef {
            path: path.to_owned(),
            reference: reference.to_owned(),
        })?;

    for raw_seg in tail.1.split('/') {
        let seg = unescape_json_pointer_token(raw_seg);
        cur = match cur {
            Value::Object(map) => map.get(&seg),
            Value::Array(arr) => seg.parse::<usize>().ok().and_then(|idx| arr.get(idx)),
            _ => None,
        }
        .ok_or_else(|| SchemaGuardError::UnresolvedRef {
            path: path.to_owned(),
            reference: reference.to_owned(),
        })?;
    }

    Ok(cur)
}

fn is_valid_type_keyword(ty: &str) -> bool {
    matches!(
        ty,
        "null" | "boolean" | "integer" | "number" | "string" | "array" | "object"
    )
}

struct SchemaDefChecker<'a> {
    root: &'a Value,
    limits: SchemaLimits,
    nodes_visited: usize,
    visiting_refs: BTreeSet<String>,
    validated_refs: BTreeSet<String>,
}

impl<'a> SchemaDefChecker<'a> {
    fn bump_node(&mut self, path: &str) -> Result<(), SchemaGuardError> {
        self.nodes_visited += 1;
        if self.nodes_visited > self.limits.max_nodes {
            return Err(SchemaGuardError::MaxNodesExceeded {
                path: path.to_owned(),
                max_nodes: self.limits.max_nodes,
            });
        }
        Ok(())
    }

    fn check_node(
        &mut self,
        node: &'a Value,
        depth: usize,
        path: &str,
    ) -> Result<(), SchemaGuardError> {
        if depth > self.limits.max_depth {
            return Err(SchemaGuardError::MaxDepthExceeded {
                path: path.to_owned(),
                max_depth: self.limits.max_depth,
            });
        }
        self.bump_node(path)?;

        match node {
            Value::Bool(_) => Ok(()),
            Value::Object(obj) => self.check_object(obj, depth, path),
            _ => Err(SchemaGuardError::InvalidSchema {
                path: path.to_owned(),
                reason: "schema node must be a JSON object or boolean".to_owned(),
            }),
        }
    }

    fn check_object(
        &mut self,
        obj: &'a Map<String, Value>,
        depth: usize,
        path: &str,
    ) -> Result<(), SchemaGuardError> {
        // 1. Validate local `$ref` strictly before anything else (fail-closed external/cyclic check).
        if let Some(ref_val) = obj.get("$ref") {
            let Some(ref_str) = ref_val.as_str() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.$ref"),
                    reason: "$ref must be a string".to_owned(),
                });
            };
            if self.visiting_refs.contains(ref_str) {
                return Err(SchemaGuardError::CyclicRef {
                    path: path.to_owned(),
                    reference: ref_str.to_owned(),
                });
            }
            let target = resolve_local_ref(self.root, ref_str, path)?;
            if !self.validated_refs.contains(ref_str) {
                self.visiting_refs.insert(ref_str.to_owned());
                self.check_node(target, depth + 1, ref_str)?;
                self.visiting_refs.remove(ref_str);
                self.validated_refs.insert(ref_str.to_owned());
            }
        }

        // 2. Reject dynamic/recursive ref escape hatches fail-closed.
        for dynamic_kw in ["$dynamicRef", "$recursiveRef"] {
            if let Some(val) = obj.get(dynamic_kw) {
                return Err(SchemaGuardError::ExternalRefForbidden {
                    path: format!("{path}.{dynamic_kw}"),
                    reference: val.to_string(),
                });
            }
        }

        // 3. Validate `type` keyword.
        if let Some(type_val) = obj.get("type") {
            match type_val {
                Value::String(s) if is_valid_type_keyword(s) => {}
                Value::Array(arr) if !arr.is_empty() => {
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err(SchemaGuardError::InvalidSchema {
                                path: format!("{path}.type"),
                                reason: "type array elements must be strings".to_owned(),
                            });
                        };
                        if !is_valid_type_keyword(s) {
                            return Err(SchemaGuardError::InvalidSchema {
                                path: format!("{path}.type"),
                                reason: format!("unsupported JSON Schema type '{s}'"),
                            });
                        }
                    }
                }
                _ => {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.type"),
                        reason: "type must be a valid JSON Schema type string or non-empty array"
                            .to_owned(),
                    });
                }
            }
        }

        // 4. Validate `enum`, `required`, numeric bounds, and non-negative integer length/item bounds.
        if let Some(enum_val) = obj.get("enum") {
            let Some(arr) = enum_val.as_array() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.enum"),
                    reason: "enum must be an array".to_owned(),
                });
            };
            if arr.is_empty() {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.enum"),
                    reason: "enum array must be non-empty".to_owned(),
                });
            }
        }

        if let Some(req_val) = obj.get("required") {
            let Some(arr) = req_val.as_array() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.required"),
                    reason: "required must be an array of strings".to_owned(),
                });
            };
            for item in arr {
                if !item.is_string() {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.required"),
                        reason: "required entries must be strings".to_owned(),
                    });
                }
            }
        }

        for num_kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
            if let Some(val) = obj.get(num_kw) {
                let Some(n) = val.as_number() else {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.{num_kw}"),
                        reason: format!("{num_kw} must be a finite number"),
                    });
                };
                let _ = JsonNum::from_number(n, &format!("{path}.{num_kw}"))?;
            }
        }

        for len_kw in ["minLength", "maxLength", "minItems", "maxItems"] {
            if let Some(val) = obj.get(len_kw)
                && val.as_u64().is_none()
            {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.{len_kw}"),
                    reason: format!("{len_kw} must be a non-negative integer"),
                });
            }
        }

        // 5. Recurse into object/array/combinator subschemas.
        if let Some(props_val) = obj.get("properties") {
            let Some(props) = props_val.as_object() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.properties"),
                    reason: "properties must be an object".to_owned(),
                });
            };
            for (k, sub) in props {
                self.check_node(sub, depth + 1, &format!("{path}.properties.{k}"))?;
            }
        }

        if let Some(add_props) = obj.get("additionalProperties") {
            self.check_node(
                add_props,
                depth + 1,
                &format!("{path}.additionalProperties"),
            )?;
        }

        if let Some(prefix_val) = obj.get("prefixItems") {
            let Some(arr) = prefix_val.as_array() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: format!("{path}.prefixItems"),
                    reason: "prefixItems must be an array of schemas".to_owned(),
                });
            };
            for (i, sub) in arr.iter().enumerate() {
                self.check_node(sub, depth + 1, &format!("{path}.prefixItems[{i}]"))?;
            }
        }

        if let Some(items_val) = obj.get("items") {
            match items_val {
                Value::Array(arr) => {
                    for (i, sub) in arr.iter().enumerate() {
                        self.check_node(sub, depth + 1, &format!("{path}.items[{i}]"))?;
                    }
                }
                sub => {
                    self.check_node(sub, depth + 1, &format!("{path}.items"))?;
                }
            }
        }

        if let Some(add_items) = obj.get("additionalItems") {
            self.check_node(add_items, depth + 1, &format!("{path}.additionalItems"))?;
        }

        for comb_kw in ["anyOf", "oneOf", "allOf"] {
            if let Some(val) = obj.get(comb_kw) {
                let Some(arr) = val.as_array() else {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.{comb_kw}"),
                        reason: format!("{comb_kw} must be a non-empty array of schemas"),
                    });
                };
                if arr.is_empty() {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.{comb_kw}"),
                        reason: format!("{comb_kw} array must be non-empty"),
                    });
                }
                for (i, sub) in arr.iter().enumerate() {
                    self.check_node(sub, depth + 1, &format!("{path}.{comb_kw}[{i}]"))?;
                }
            }
        }

        if let Some(not_sub) = obj.get("not") {
            self.check_node(not_sub, depth + 1, &format!("{path}.not"))?;
        }

        // 6. Inspect `$defs` and `definitions` (tracking each pointer in `visiting_refs` so even
        // unreferenced definition cycles or external `$ref`s are caught fail-closed).
        for defs_kw in ["$defs", "definitions"] {
            if let Some(defs_val) = obj.get(defs_kw) {
                let Some(defs_map) = defs_val.as_object() else {
                    return Err(SchemaGuardError::InvalidSchema {
                        path: format!("{path}.{defs_kw}"),
                        reason: format!("{defs_kw} must be an object"),
                    });
                };
                for (k, sub) in defs_map {
                    let ptr = format!("#/{defs_kw}/{}", escape_json_pointer_token(k));
                    if depth == 0 {
                        if self.validated_refs.contains(&ptr) {
                            continue;
                        }
                        self.visiting_refs.insert(ptr.clone());
                        self.check_node(sub, depth + 1, &ptr)?;
                        self.visiting_refs.remove(&ptr);
                        self.validated_refs.insert(ptr);
                    } else {
                        self.check_node(sub, depth + 1, &format!("{path}.{defs_kw}.{k}"))?;
                    }
                }
            }
        }

        Ok(())
    }
}

/// Validate a JSON Schema definition (Draft-07 or 2020-12) against resource bounds,
/// fail-closed external `$ref` prohibition, and local `$ref` cycle detection.
pub fn validate_json_schema_definition(
    schema: &Value,
    limits: SchemaLimits,
) -> Result<(), SchemaGuardError> {
    let mut checker = SchemaDefChecker {
        root: schema,
        limits,
        nodes_visited: 0,
        visiting_refs: BTreeSet::new(),
        validated_refs: BTreeSet::new(),
    };
    checker.check_node(schema, 0, "$")
}

struct InstanceValidator<'a> {
    root_schema: &'a Value,
    limits: SchemaLimits,
    nodes_visited: usize,
}

impl<'a> InstanceValidator<'a> {
    fn bump_node(&mut self, path: &str) -> Result<(), SchemaGuardError> {
        self.nodes_visited += 1;
        if self.nodes_visited > self.limits.max_nodes {
            return Err(SchemaGuardError::MaxNodesExceeded {
                path: path.to_owned(),
                max_nodes: self.limits.max_nodes,
            });
        }
        Ok(())
    }

    fn check_instance_bounds(
        &mut self,
        instance: &Value,
        depth: usize,
        path: &str,
    ) -> Result<(), SchemaGuardError> {
        if depth > self.limits.max_depth {
            return Err(SchemaGuardError::MaxDepthExceeded {
                path: path.to_owned(),
                max_depth: self.limits.max_depth,
            });
        }
        self.bump_node(path)?;
        match instance {
            Value::Number(n) => {
                let _ = JsonNum::from_number(n, path)?;
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.check_instance_bounds(item, depth + 1, &format!("{path}[{i}]"))?;
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    self.check_instance_bounds(v, depth + 1, &format!("{path}.{k}"))?;
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
        Ok(())
    }

    fn validate_node(
        &mut self,
        schema: &'a Value,
        instance: &Value,
        depth: usize,
        path: &str,
        active_refs: &mut BTreeSet<String>,
    ) -> Result<(), SchemaGuardError> {
        if depth > self.limits.max_depth {
            return Err(SchemaGuardError::MaxDepthExceeded {
                path: path.to_owned(),
                max_depth: self.limits.max_depth,
            });
        }
        self.bump_node(path)?;

        let obj = match schema {
            Value::Bool(true) => return Ok(()),
            Value::Bool(false) => {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: "rejected by boolean false schema".to_owned(),
                });
            }
            Value::Object(map) => map,
            _ => {
                return Err(SchemaGuardError::InvalidSchema {
                    path: path.to_owned(),
                    reason: "schema must be an object or boolean".to_owned(),
                });
            }
        };

        // 1. Resolve local `$ref` (2020-12 permits sibling keywords alongside `$ref`).
        if let Some(ref_val) = obj.get("$ref") {
            let Some(ref_str) = ref_val.as_str() else {
                return Err(SchemaGuardError::InvalidSchema {
                    path: path.to_owned(),
                    reason: "$ref must be a string".to_owned(),
                });
            };
            if active_refs.contains(ref_str) {
                return Err(SchemaGuardError::CyclicRef {
                    path: path.to_owned(),
                    reference: ref_str.to_owned(),
                });
            }
            let target = resolve_local_ref(self.root_schema, ref_str, path)?;
            active_refs.insert(ref_str.to_owned());
            let res = self.validate_node(target, instance, depth + 1, path, active_refs);
            active_refs.remove(ref_str);
            res?;
        }

        // 2. `type`
        if let Some(type_val) = obj.get("type") {
            let matched = match type_val {
                Value::String(ty) => matches_type(ty, instance, path)?,
                Value::Array(arr) => {
                    let mut ok = false;
                    for item in arr {
                        if let Some(ty) = item.as_str()
                            && matches_type(ty, instance, path)?
                        {
                            ok = true;
                            break;
                        }
                    }
                    ok
                }
                _ => false,
            };
            if !matched {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!("value does not match expected type {type_val}"),
                });
            }
        }

        // 3. `const`
        if let Some(const_val) = obj.get("const")
            && !json_schema_eq(const_val, instance)
        {
            return Err(SchemaGuardError::ValidationFailed {
                path: path.to_owned(),
                reason: "value does not equal required const".to_owned(),
            });
        }

        // 4. `enum`
        if let Some(Value::Array(variants)) = obj.get("enum")
            && !variants.iter().any(|v| json_schema_eq(v, instance))
        {
            return Err(SchemaGuardError::ValidationFailed {
                path: path.to_owned(),
                reason: "value is not in allowed enum set".to_owned(),
            });
        }

        // 5. Numeric bounds (when instance is a number)
        if let Value::Number(inst_num) = instance {
            let val = JsonNum::from_number(inst_num, path)?;
            if let Some(min_n) = obj.get("minimum").and_then(Value::as_number) {
                let bound = JsonNum::from_number(min_n, path)?;
                if val.cmp_num(bound) == Ordering::Less {
                    return Err(SchemaGuardError::ValidationFailed {
                        path: path.to_owned(),
                        reason: format!("number {inst_num} is less than minimum {min_n}"),
                    });
                }
            }
            if let Some(max_n) = obj.get("maximum").and_then(Value::as_number) {
                let bound = JsonNum::from_number(max_n, path)?;
                if val.cmp_num(bound) == Ordering::Greater {
                    return Err(SchemaGuardError::ValidationFailed {
                        path: path.to_owned(),
                        reason: format!("number {inst_num} exceeds maximum {max_n}"),
                    });
                }
            }
            if let Some(ex_min_n) = obj.get("exclusiveMinimum").and_then(Value::as_number) {
                let bound = JsonNum::from_number(ex_min_n, path)?;
                if val.cmp_num(bound) != Ordering::Greater {
                    return Err(SchemaGuardError::ValidationFailed {
                        path: path.to_owned(),
                        reason: format!(
                            "number {inst_num} must be strictly greater than {ex_min_n}"
                        ),
                    });
                }
            }
            if let Some(ex_max_n) = obj.get("exclusiveMaximum").and_then(Value::as_number) {
                let bound = JsonNum::from_number(ex_max_n, path)?;
                if val.cmp_num(bound) != Ordering::Less {
                    return Err(SchemaGuardError::ValidationFailed {
                        path: path.to_owned(),
                        reason: format!("number {inst_num} must be strictly less than {ex_max_n}"),
                    });
                }
            }
        }

        // 6. String bounds (Unicode scalar value length per JSON Schema spec)
        if let Value::String(s) = instance {
            let char_len = s.chars().count() as u64;
            if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
                && char_len < min_len
            {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!("string length {char_len} is less than minLength {min_len}"),
                });
            }
            if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64)
                && char_len > max_len
            {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!("string length {char_len} exceeds maxLength {max_len}"),
                });
            }
        }

        // 7. Array keywords (`minItems`, `maxItems`, `prefixItems`, `items`, `additionalItems`)
        if let Value::Array(items) = instance {
            let len = items.len() as u64;
            if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
                && len < min_items
            {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!("array length {len} is less than minItems {min_items}"),
                });
            }
            if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
                && len > max_items
            {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!("array length {len} exceeds maxItems {max_items}"),
                });
            }

            let mut prefix_count = 0usize;
            if let Some(Value::Array(prefix_schemas)) = obj.get("prefixItems") {
                prefix_count = prefix_schemas.len();
                for (i, (item, sub)) in items.iter().zip(prefix_schemas.iter()).enumerate() {
                    let mut child_refs = BTreeSet::new();
                    self.validate_node(
                        sub,
                        item,
                        depth + 1,
                        &format!("{path}[{i}]"),
                        &mut child_refs,
                    )?;
                }
            }

            if let Some(items_schema) = obj.get("items") {
                match items_schema {
                    Value::Array(tuple_schemas) => {
                        for (i, (item, sub)) in items.iter().zip(tuple_schemas.iter()).enumerate() {
                            let mut child_refs = BTreeSet::new();
                            self.validate_node(
                                sub,
                                item,
                                depth + 1,
                                &format!("{path}[{i}]"),
                                &mut child_refs,
                            )?;
                        }
                        if let Some(add_items) = obj.get("additionalItems") {
                            for (i, item) in items.iter().enumerate().skip(tuple_schemas.len()) {
                                let mut child_refs = BTreeSet::new();
                                self.validate_node(
                                    add_items,
                                    item,
                                    depth + 1,
                                    &format!("{path}[{i}]"),
                                    &mut child_refs,
                                )?;
                            }
                        }
                    }
                    sub => {
                        for (i, item) in items.iter().enumerate().skip(prefix_count) {
                            let mut child_refs = BTreeSet::new();
                            self.validate_node(
                                sub,
                                item,
                                depth + 1,
                                &format!("{path}[{i}]"),
                                &mut child_refs,
                            )?;
                        }
                    }
                }
            }
        }

        // 8. Object keywords (`required`, `properties`, `additionalProperties`)
        if let Value::Object(inst_map) = instance {
            if let Some(Value::Array(req_keys)) = obj.get("required") {
                for req in req_keys {
                    if let Some(k) = req.as_str()
                        && !inst_map.contains_key(k)
                    {
                        return Err(SchemaGuardError::ValidationFailed {
                            path: path.to_owned(),
                            reason: format!("missing required property '{k}'"),
                        });
                    }
                }
            }

            let props_map = obj.get("properties").and_then(Value::as_object);
            if let Some(props) = props_map {
                for (k, prop_schema) in props {
                    if let Some(prop_val) = inst_map.get(k) {
                        let mut child_refs = BTreeSet::new();
                        self.validate_node(
                            prop_schema,
                            prop_val,
                            depth + 1,
                            &format!("{path}.{k}"),
                            &mut child_refs,
                        )?;
                    }
                }
            }

            if let Some(add_props) = obj.get("additionalProperties") {
                for (k, v) in inst_map {
                    let known = props_map.is_some_and(|p| p.contains_key(k));
                    if !known {
                        let mut child_refs = BTreeSet::new();
                        self.validate_node(
                            add_props,
                            v,
                            depth + 1,
                            &format!("{path}.{k}"),
                            &mut child_refs,
                        )?;
                    }
                }
            }
        }

        // 9. Combinators (`allOf`, `anyOf`, `oneOf`, `not`)
        if let Some(Value::Array(all_schemas)) = obj.get("allOf") {
            for sub in all_schemas {
                self.validate_node(sub, instance, depth + 1, path, active_refs)?;
            }
        }

        if let Some(Value::Array(any_schemas)) = obj.get("anyOf") {
            let mut matched = false;
            for sub in any_schemas {
                match self.validate_node(sub, instance, depth + 1, path, active_refs) {
                    Ok(()) => {
                        matched = true;
                        break;
                    }
                    Err(err) if err.is_recoverable_mismatch() => {}
                    Err(fatal) => return Err(fatal),
                }
            }
            if !matched {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: "value failed to match any branch in anyOf".to_owned(),
                });
            }
        }

        if let Some(Value::Array(one_schemas)) = obj.get("oneOf") {
            let mut matches = 0usize;
            for sub in one_schemas {
                match self.validate_node(sub, instance, depth + 1, path, active_refs) {
                    Ok(()) => matches += 1,
                    Err(err) if err.is_recoverable_mismatch() => {}
                    Err(fatal) => return Err(fatal),
                }
            }
            if matches != 1 {
                return Err(SchemaGuardError::ValidationFailed {
                    path: path.to_owned(),
                    reason: format!(
                        "value matched {matches} branches in oneOf (expected exactly 1)"
                    ),
                });
            }
        }

        if let Some(not_sub) = obj.get("not") {
            match self.validate_node(not_sub, instance, depth + 1, path, active_refs) {
                Ok(()) => {
                    return Err(SchemaGuardError::ValidationFailed {
                        path: path.to_owned(),
                        reason: "value unexpectedly matched forbidden 'not' subschema".to_owned(),
                    });
                }
                Err(err) if err.is_recoverable_mismatch() => {}
                Err(fatal) => return Err(fatal),
            }
        }

        Ok(())
    }
}

fn matches_type(ty: &str, instance: &Value, path: &str) -> Result<bool, SchemaGuardError> {
    match ty {
        "null" => Ok(instance.is_null()),
        "boolean" => Ok(instance.is_boolean()),
        "integer" => match instance {
            Value::Number(n) => is_exact_json_integer(n, path),
            _ => Ok(false),
        },
        "number" => match instance {
            Value::Number(n) => {
                let _ = JsonNum::from_number(n, path)?;
                Ok(true)
            }
            _ => Ok(false),
        },
        "string" => Ok(instance.is_string()),
        "array" => Ok(instance.is_array()),
        "object" => Ok(instance.is_object()),
        other => Err(SchemaGuardError::InvalidSchema {
            path: path.to_owned(),
            reason: format!("unsupported JSON Schema type '{other}'"),
        }),
    }
}

/// Validate a JSON `instance` against a JSON Schema (Draft-07 or 2020-12) under `limits`.
///
/// Always validates the schema definition first (rejecting external `$ref`, cyclic `$ref`, and
/// schema depth/node budget exhaustion fail-closed), then checks instance bounds and keywords.
pub fn validate_json_against_schema(
    schema: &Value,
    instance: &Value,
    limits: SchemaLimits,
) -> Result<(), SchemaGuardError> {
    validate_json_schema_definition(schema, limits)?;
    let mut validator = InstanceValidator {
        root_schema: schema,
        limits,
        nodes_visited: 0,
    };
    validator.check_instance_bounds(instance, 0, "$")?;
    let mut active_refs = BTreeSet::new();
    validator.validate_node(schema, instance, 0, "$", &mut active_refs)
}

/// Truncate `s` to at most `max_bytes` bytes without splitting a multi-byte UTF-8 codepoint.
#[must_use]
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn has_ascii_prefix_ignore_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_network_uri(s: &str) -> bool {
    URI_SCHEMES
        .iter()
        .any(|scheme| has_ascii_prefix_ignore_case(s, scheme))
}

fn looks_like_path_value(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || is_network_uri(trimmed) {
        return false;
    }
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
        || trimmed == ".."
        || trimmed == "."
        || trimmed == "~"
        || has_ascii_prefix_ignore_case(trimmed, "file://")
        || is_windows_drive_prefix(trimmed)
}

fn is_path_like_leaf_key(leaf_key: &str) -> bool {
    let lower = leaf_key.to_ascii_lowercase();
    PATH_LIKE_KEYS.contains(&lower.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileUriDecodeError {
    MalformedPercentEncoding,
    ContainsNulByte,
    InvalidUtf8,
}

impl FileUriDecodeError {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedPercentEncoding => "malformed percent-encoding in file:// URI",
            Self::ContainsNulByte => "NUL byte in file:// URI path",
            Self::InvalidUtf8 => "invalid UTF-8 in percent-decoded file:// URI path",
        }
    }
}

#[inline]
const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_uri_path(input: &str) -> Result<String, FileUriDecodeError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(FileUriDecodeError::MalformedPercentEncoding);
            }
            let Some(hi) = decode_hex_nibble(bytes[i + 1]) else {
                return Err(FileUriDecodeError::MalformedPercentEncoding);
            };
            let Some(lo) = decode_hex_nibble(bytes[i + 2]) else {
                return Err(FileUriDecodeError::MalformedPercentEncoding);
            };
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(FileUriDecodeError::ContainsNulByte);
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return Err(FileUriDecodeError::ContainsNulByte);
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| FileUriDecodeError::InvalidUtf8)
}

fn canonicalize_path_checked(raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_network_uri(trimmed) {
        return Ok(None);
    }

    let stripped = if has_ascii_prefix_ignore_case(trimmed, "file://") {
        let rest = &trimmed[7..];
        let raw_path = if has_ascii_prefix_ignore_case(rest, "localhost/") {
            format!("/{}", &rest["localhost/".len()..])
        } else if rest.eq_ignore_ascii_case("localhost") {
            "/".to_owned()
        } else {
            rest.to_owned()
        };
        percent_decode_uri_path(&raw_path).map_err(FileUriDecodeError::as_str)?
    } else {
        if trimmed.as_bytes().contains(&0) {
            return Err("NUL byte in path argument");
        }
        trimmed.to_owned()
    };

    let slash_norm = stripped.replace('\\', "/");

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PathRoot {
        Absolute,
        Home,
        WindowsDrive(char),
        Relative,
    }

    let (root, remainder) = if let Some(rest) = slash_norm.strip_prefix("~/") {
        (PathRoot::Home, rest)
    } else if slash_norm == "~" {
        (PathRoot::Home, "")
    } else if is_windows_drive_prefix(&slash_norm) {
        let drive = slash_norm.as_bytes()[0].to_ascii_uppercase() as char;
        (PathRoot::WindowsDrive(drive), &slash_norm[3..])
    } else if let Some(rest) = slash_norm.strip_prefix('/') {
        (PathRoot::Absolute, rest)
    } else {
        (PathRoot::Relative, slash_norm.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in remainder.split('/') {
        match seg {
            "" | "." => {}
            ".." => match stack.last() {
                Some(&last) if last != ".." => {
                    stack.pop();
                }
                _ => match root {
                    PathRoot::Absolute | PathRoot::WindowsDrive(_) => {
                        // Clamp above root for absolute and drive-rooted paths.
                    }
                    PathRoot::Relative | PathRoot::Home => {
                        stack.push("..");
                    }
                },
            },
            normal => stack.push(normal),
        }
    }

    let joined = stack.join("/");
    let normalized = match root {
        PathRoot::Absolute => format!("/{joined}"),
        PathRoot::Home => {
            if joined.is_empty() {
                "~".to_owned()
            } else {
                format!("~/{joined}")
            }
        }
        PathRoot::WindowsDrive(drive) => format!("{drive}:/{joined}"),
        PathRoot::Relative => {
            if joined.is_empty() {
                ".".to_owned()
            } else {
                joined
            }
        }
    };
    Ok(Some(normalized))
}

/// Lexically normalize a filesystem path or `file://` URI, percent-decoding `file://` URI
/// path bytes and resolving `.` and `..` segments deterministically (clamping absolute paths
/// at root). Returns `None` for empty inputs, network URIs, NUL bytes, or invalid percent-encodings.
#[must_use]
pub fn canonicalize_path(raw: &str) -> Option<String> {
    canonicalize_path_checked(raw).ok().flatten()
}

/// Extract all lowercased URI hosts (`http`, `https`, `ws`, `wss`, `ssh`, `ftp`) from `input`.
fn extract_uri_hosts(input: &str, out: &mut BTreeSet<String>) {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let mut next_match: Option<(usize, usize)> = None;
        for scheme in URI_SCHEMES {
            if let Some(rel) = lower[cursor..].find(scheme) {
                let abs = cursor + rel;
                let candidate = (abs, scheme.len());
                if next_match.is_none_or(|best| candidate.0 < best.0) {
                    next_match = Some(candidate);
                }
            }
        }
        let Some((pos, scheme_len)) = next_match else {
            break;
        };
        let auth_start = pos + scheme_len;
        let rest = &lower[auth_start..];
        let host_opt = parse_authority_host(rest);
        if let Some(host) = host_opt {
            out.insert(host);
        }
        cursor = auth_start;
    }
}

fn parse_authority_host(after_scheme: &str) -> Option<String> {
    if after_scheme.is_empty() {
        return None;
    }
    let end = after_scheme
        .find(|c: char| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '/' | '?' | '#' | '"' | '\'' | ')' | '>' | ',' | ';' | '`'
                )
        })
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..end];
    if authority.is_empty() {
        return None;
    }
    let hostport = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }
    if let Some(bracket_rest) = hostport.strip_prefix('[') {
        let close = bracket_rest.find(']')?;
        let ipv6 = &bracket_rest[..close];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return None;
        }
        return Some(format!("[{ipv6}]"));
    }
    let host = match hostport.find(':') {
        Some(idx) => &hostport[..idx],
        None => hostport,
    };
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    Some(host.to_owned())
}

fn value_as_amount_cents(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_i64() {
        Some(n)
    } else if let Some(u) = val.as_u64() {
        Some(i64::try_from(u).unwrap_or(i64::MAX))
    } else if let Some(f) = val.as_f64() {
        if f.is_finite() {
            Some(f.round() as i64)
        } else {
            None
        }
    } else {
        None
    }
}

fn lookup_dotted<'a>(root: &'a Value, dotted: &str) -> Option<&'a Value> {
    if let Some(direct) = root.get(dotted) {
        return Some(direct);
    }
    let mut cur = root;
    for seg in dotted.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

struct ArgProjector<'a> {
    limits: SchemaLimits,
    amount_param_key: Option<&'a str>,
    visited_nodes: usize,
    paths: BTreeSet<String>,
    hosts: BTreeSet<String>,
    keys: BTreeSet<String>,
    values: BTreeSet<String>,
    seen_int: bool,
    min_int: i64,
    max_int: i64,
    discovered_explicit_amount: Option<i64>,
    discovered_well_known_amount: Option<i64>,
    truncated: bool,
    truncation_reason: Option<String>,
}

impl<'a> ArgProjector<'a> {
    fn mark_truncated(&mut self, reason: impl Into<String>) {
        self.truncated = true;
        if self.truncation_reason.is_none() {
            self.truncation_reason = Some(reason.into());
        }
    }

    fn record_int(&mut self, v: i64) {
        if !self.seen_int {
            self.seen_int = true;
            self.min_int = v;
            self.max_int = v;
        } else {
            if v < self.min_int {
                self.min_int = v;
            }
            if v > self.max_int {
                self.max_int = v;
            }
        }
    }

    fn walk(&mut self, value: &Value, path: &str, leaf_key: Option<&str>, depth: usize) {
        let loc = if path.is_empty() { "$" } else { path };
        if depth > self.limits.max_depth {
            self.mark_truncated(format!(
                "projection depth limit ({}) exceeded at '{loc}'",
                self.limits.max_depth
            ));
            return;
        }
        if self.visited_nodes >= self.limits.max_nodes {
            self.mark_truncated(format!(
                "projection node limit ({}) exceeded at '{loc}'",
                self.limits.max_nodes
            ));
            return;
        }
        self.visited_nodes += 1;

        match value {
            Value::Object(map) => {
                if map.is_empty() && !path.is_empty() {
                    self.keys.insert(path.to_owned());
                    return;
                }
                for (k, v) in map {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    self.walk(v, &child_path, Some(k.as_str()), depth + 1);
                }
            }
            Value::Array(items) => {
                if items.is_empty() && !path.is_empty() {
                    self.keys.insert(path.to_owned());
                    return;
                }
                for (idx, item) in items.iter().enumerate() {
                    let child_path = format!("{path}[{idx}]");
                    self.walk(item, &child_path, leaf_key, depth + 1);
                }
            }
            Value::Null => {
                self.keys.insert(loc.to_owned());
                self.values.insert(format!("{loc}=null"));
            }
            Value::Bool(b) => {
                self.keys.insert(loc.to_owned());
                self.values.insert(format!("{loc}={b}"));
            }
            Value::Number(n) => {
                self.keys.insert(loc.to_owned());

                let formatted = if let Some(i) = n.as_i64() {
                    self.record_int(i);
                    i.to_string()
                } else if let Some(u) = n.as_u64() {
                    let clamped = i64::try_from(u).unwrap_or(i64::MAX);
                    self.record_int(clamped);
                    u.to_string()
                } else if let Some(f) = n.as_f64() {
                    if f.is_finite() {
                        if f.fract() == 0.0 && f.abs() <= MAX_EXACT_F64_INT {
                            self.record_int(f as i64);
                        }
                        f.to_string()
                    } else {
                        self.mark_truncated(format!("non-finite number at '{loc}'"));
                        return;
                    }
                } else {
                    self.mark_truncated(format!("unrepresentable number at '{loc}'"));
                    return;
                };
                self.values.insert(format!("{loc}={formatted}"));

                if let Some(lk) = leaf_key {
                    if self.discovered_explicit_amount.is_none()
                        && self.amount_param_key == Some(lk)
                        && let Some(cents) = value_as_amount_cents(value)
                    {
                        self.discovered_explicit_amount = Some(cents);
                    }
                    if self.discovered_well_known_amount.is_none()
                        && matches!(lk, "amountCents" | "amount_cents")
                        && let Some(cents) = value_as_amount_cents(value)
                    {
                        self.discovered_well_known_amount = Some(cents);
                    }
                }
            }
            Value::String(s) => {
                self.keys.insert(loc.to_owned());

                if s.len() > self.limits.max_string_value_bytes {
                    self.mark_truncated(format!(
                        "string byte limit ({}) exceeded at '{loc}'",
                        self.limits.max_string_value_bytes
                    ));
                }
                let bounded = truncate_utf8(s, self.limits.max_string_value_bytes);
                self.values.insert(format!("{loc}={bounded}"));

                extract_uri_hosts(s, &mut self.hosts);

                let should_extract_path =
                    looks_like_path_value(s) || leaf_key.is_some_and(is_path_like_leaf_key);
                if should_extract_path {
                    match canonicalize_path_checked(s) {
                        Ok(Some(canon)) => {
                            if canon.len() > self.limits.max_string_value_bytes {
                                self.mark_truncated(format!(
                                    "canonicalized path exceeds {} bytes at '{loc}'",
                                    self.limits.max_string_value_bytes
                                ));
                            }
                            let bounded_path =
                                truncate_utf8(&canon, self.limits.max_string_value_bytes)
                                    .to_owned();
                            self.paths.insert(bounded_path);
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            self.mark_truncated(format!(
                                "invalid path encoding at '{loc}': {reason}"
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn project_arguments_inner(
    args: &Value,
    amount_param_key: Option<&str>,
    limits: SchemaLimits,
) -> (ProjectedArgs, Option<String>) {
    let mut projector = ArgProjector {
        limits,
        amount_param_key,
        visited_nodes: 0,
        paths: BTreeSet::new(),
        hosts: BTreeSet::new(),
        keys: BTreeSet::new(),
        values: BTreeSet::new(),
        seen_int: false,
        min_int: 0,
        max_int: 0,
        discovered_explicit_amount: None,
        discovered_well_known_amount: None,
        truncated: false,
        truncation_reason: None,
    };

    projector.walk(args, "", None, 0);

    let explicit_top_amount = amount_param_key
        .and_then(|k| lookup_dotted(args, k))
        .and_then(value_as_amount_cents);
    let well_known_top_amount = lookup_dotted(args, "amountCents")
        .or_else(|| lookup_dotted(args, "amount_cents"))
        .and_then(value_as_amount_cents);

    let amount_cents = explicit_top_amount
        .or(projector.discovered_explicit_amount)
        .or(well_known_top_amount)
        .or(projector.discovered_well_known_amount)
        .unwrap_or(0);

    let cap = limits.max_projection_entries;
    if projector.paths.len() > cap {
        projector.mark_truncated(format!(
            "arg_paths count ({}) exceeds max_projection_entries ({cap})",
            projector.paths.len()
        ));
    }
    if projector.hosts.len() > cap {
        projector.mark_truncated(format!(
            "arg_hosts count ({}) exceeds max_projection_entries ({cap})",
            projector.hosts.len()
        ));
    }
    if projector.keys.len() > cap {
        projector.mark_truncated(format!(
            "arg_keys count ({}) exceeds max_projection_entries ({cap})",
            projector.keys.len()
        ));
    }
    if projector.values.len() > cap {
        projector.mark_truncated(format!(
            "arg_values count ({}) exceeds max_projection_entries ({cap})",
            projector.values.len()
        ));
    }

    let truncated = projector.truncated;
    let reason = projector.truncation_reason;
    let projected = ProjectedArgs {
        amount_cents,
        arg_paths: projector.paths.into_iter().take(cap).collect(),
        arg_hosts: projector.hosts.into_iter().take(cap).collect(),
        arg_keys: projector.keys.into_iter().take(cap).collect(),
        arg_values: projector.values.into_iter().take(cap).collect(),
        arg_min_int: if projector.seen_int {
            projector.min_int
        } else {
            0
        },
        arg_max_int: if projector.seen_int {
            projector.max_int
        } else {
            0
        },
        truncated,
    };
    (projected, reason)
}

/// Deterministically project arbitrary nested JSON tool arguments into [`ProjectedArgs`]
/// (matching the v2 `AppPolicyContext` Cedar attributes: `arg_paths`, `arg_hosts`, `arg_keys`,
/// `arg_values`, `arg_min_int`, `arg_max_int`, `amount_cents`).
///
/// Sets [`ProjectedArgs::truncated`] to `true` whenever any depth, node, string byte, set
/// entry cap, or path encoding soundness bound is exceeded. Reference-monitor admission paths
/// MUST use [`try_project_arguments_for_policy`] (or reject when `projected.truncated` is true)
/// so dropped elements can never evade Cedar `forbid` rules (Invariant I3).
#[must_use]
pub fn project_arguments_for_policy(
    args: &Value,
    amount_param_key: Option<&str>,
    limits: SchemaLimits,
) -> ProjectedArgs {
    project_arguments_inner(args, amount_param_key, limits).0
}

/// Fail-closed lossless structural argument projection (Invariant I3).
///
/// Returns `Err(SchemaGuardError::ProjectionTruncated)` whenever any projection bound
/// (`max_depth`, `max_nodes`, `max_string_value_bytes`, `max_projection_entries`) or
/// `file://` URI decoding soundness check fails, guaranteeing no dropped argument can evade
/// downstream Cedar `forbid` rules.
pub fn try_project_arguments_for_policy(
    args: &Value,
    amount_param_key: Option<&str>,
    limits: SchemaLimits,
) -> Result<ProjectedArgs, SchemaGuardError> {
    let (projected, reason) = project_arguments_inner(args, amount_param_key, limits);
    if projected.truncated {
        return Err(SchemaGuardError::ProjectionTruncated {
            reason: reason.unwrap_or_else(|| "projection bound exceeded".to_owned()),
        });
    }
    Ok(projected)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn lossless_nested_object_and_array_projection() {
        let args = json!({
            "options": {
                "force": true,
                "retries": 3,
                "label": null
            },
            "items": [
                {
                    "path": "/workspace/src/../../etc/passwd",
                    "url": "https://API.Example.COM:8443/v1/upload",
                    "count": -5
                },
                {
                    "path": "file:///var/log/../tmp/out.txt",
                    "endpoint": "wss://stream.internal.local:9000/feed",
                    "count": 42
                }
            ],
            "amountCents": 12_500
        });

        let projected = project_arguments_for_policy(&args, None, SchemaLimits::default());

        assert_eq!(projected.amount_cents, 12_500);
        assert_eq!(projected.arg_min_int, -5);
        assert_eq!(projected.arg_max_int, 12_500);

        // Lexically normalized paths (collapsed `..` segments and stripped `file://`).
        assert_eq!(
            projected.arg_paths,
            vec!["/etc/passwd".to_owned(), "/var/tmp/out.txt".to_owned()]
        );

        // Lowercased deduplicated hosts from nested URIs.
        assert_eq!(
            projected.arg_hosts,
            vec![
                "api.example.com".to_owned(),
                "stream.internal.local".to_owned()
            ]
        );

        // Lossless dotted leaf keys and exact scalar bindings — never collapsed to `*_present`.
        assert!(projected.arg_keys.contains(&"options.force".to_owned()));
        assert!(projected.arg_keys.contains(&"options.retries".to_owned()));
        assert!(projected.arg_keys.contains(&"options.label".to_owned()));
        assert!(projected.arg_keys.contains(&"items[0].path".to_owned()));
        assert!(projected.arg_keys.contains(&"items[1].endpoint".to_owned()));

        assert!(
            projected
                .arg_values
                .contains(&"options.force=true".to_owned())
        );
        assert!(
            projected
                .arg_values
                .contains(&"options.retries=3".to_owned())
        );
        assert!(
            projected
                .arg_values
                .contains(&"options.label=null".to_owned())
        );
        assert!(
            projected
                .arg_values
                .contains(&"items[0].count=-5".to_owned())
        );
        assert!(
            projected
                .arg_values
                .contains(&"items[1].count=42".to_owned())
        );
        assert!(projected.arg_keys.iter().all(|k| !k.ends_with("_present")));
    }

    #[test]
    fn projection_explicit_amount_key_and_utf8_truncation() {
        let long_str = "é".repeat(200); // 400 bytes, 200 multi-byte chars
        let args = json!({
            "payment": { "total": 99_900 },
            "note": long_str,
            "relPath": "./a/b/../c/./file.rs",
            "homePath": "~/docs/../.ssh/id_ed25519",
            "embedded": "mirror http://127.0.0.1:8080/a and ssh://git@GitHub.COM:22/org/repo"
        });

        let limits = SchemaLimits {
            max_string_value_bytes: 15,
            ..SchemaLimits::default()
        };
        let projected = project_arguments_for_policy(&args, Some("payment.total"), limits);
        assert_eq!(projected.amount_cents, 99_900);
        assert!(projected.arg_paths.contains(&"a/c/file.rs".to_owned()));
        assert!(projected.arg_paths.contains(&"~/.ssh/id_ed255".to_owned()));
        assert_eq!(
            projected.arg_hosts,
            vec!["127.0.0.1".to_owned(), "github.com".to_owned()]
        );

        let note_entry = projected
            .arg_values
            .iter()
            .find(|v| v.starts_with("note="))
            .expect("note entry present");
        let val_part = &note_entry["note=".len()..];
        assert!(val_part.len() <= 15);
        assert!(val_part.chars().all(|c| c == 'é'));
    }

    #[test]
    fn external_ref_is_rejected_fail_closed() {
        for bad_ref in [
            "http://evil.example/schema.json",
            "https://schemas.example.com/tool.json#/$defs/Arg",
            "file:///etc/passwd",
            "ftp://files.example.net/a.json",
            "../other.json#/definitions/Foo",
        ] {
            let schema = json!({
                "type": "object",
                "properties": {
                    "x": { "$ref": bad_ref }
                }
            });
            let err = validate_json_schema_definition(&schema, SchemaLimits::default())
                .expect_err("external $ref must be rejected");
            assert!(
                matches!(err, SchemaGuardError::ExternalRefForbidden { .. }),
                "expected ExternalRefForbidden for {bad_ref}, got {err:?}"
            );
        }
    }

    #[test]
    fn cyclic_ref_is_rejected() {
        let direct_cycle = json!({
            "$defs": {
                "a": { "$ref": "#/$defs/b" },
                "b": { "$ref": "#/$defs/a" }
            },
            "$ref": "#/$defs/a"
        });
        let err = validate_json_schema_definition(&direct_cycle, SchemaLimits::default())
            .expect_err("cyclic $ref must fail");
        assert!(matches!(err, SchemaGuardError::CyclicRef { .. }));

        let structural_cycle = json!({
            "definitions": {
                "node": {
                    "type": "object",
                    "properties": {
                        "next": { "$ref": "#/definitions/node" }
                    }
                }
            },
            "$ref": "#/definitions/node"
        });
        let err2 = validate_json_schema_definition(&structural_cycle, SchemaLimits::default())
            .expect_err("recursive cyclic $ref must fail");
        assert!(matches!(err2, SchemaGuardError::CyclicRef { .. }));
    }

    #[test]
    fn depth_and_node_bounds_reject_pathological_schemas() {
        // Deeply nested schema exceeding `max_depth`.
        let mut deep = json!({ "type": "string" });
        for _ in 0..10 {
            deep = json!({
                "type": "object",
                "properties": { "nested": deep }
            });
        }
        let tight_depth = SchemaLimits {
            max_depth: 5,
            ..SchemaLimits::default()
        };
        let err = validate_json_schema_definition(&deep, tight_depth)
            .expect_err("excessive depth must fail");
        assert!(matches!(err, SchemaGuardError::MaxDepthExceeded { .. }));

        // Wide schema exceeding `max_nodes`.
        let mut props = Map::new();
        for i in 0..40 {
            props.insert(format!("field_{i}"), json!({ "type": "integer" }));
        }
        let wide = json!({
            "type": "object",
            "properties": Value::Object(props)
        });
        let tight_nodes = SchemaLimits {
            max_nodes: 20,
            ..SchemaLimits::default()
        };
        let err_nodes = validate_json_schema_definition(&wide, tight_nodes)
            .expect_err("excessive nodes must fail");
        assert!(matches!(
            err_nodes,
            SchemaGuardError::MaxNodesExceeded { .. }
        ));
    }

    #[test]
    fn draft07_and_2020_12_core_keywords_and_exact_integer_typing() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$defs": {
                "nonEmptyStr": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 32
                }
            },
            "type": "object",
            "required": ["id", "count", "mode", "tuple"],
            "properties": {
                "id": { "$ref": "#/$defs/nonEmptyStr" },
                "count": {
                    "type": "integer",
                    "minimum": 0,
                    "exclusiveMaximum": 100
                },
                "mode": {
                    "oneOf": [
                        { "const": "fast" },
                        { "enum": ["safe", "strict"] }
                    ]
                },
                "optionalTag": {
                    "type": ["string", "null"]
                },
                "tuple": {
                    "type": "array",
                    "prefixItems": [
                        { "type": "string" },
                        { "type": "integer" }
                    ],
                    "items": { "type": "boolean" },
                    "minItems": 2,
                    "maxItems": 4
                },
                "payload": {
                    "anyOf": [
                        { "type": "string" },
                        {
                            "type": "object",
                            "required": ["code"],
                            "properties": { "code": { "type": "integer" } },
                            "additionalProperties": false
                        }
                    ],
                    "not": { "const": "forbidden" }
                }
            },
            "additionalProperties": false
        });

        // Valid instance passes.
        let good = json!({
            "id": "req-1",
            "count": 42,
            "mode": "strict",
            "optionalTag": null,
            "tuple": ["head", 7, true],
            "payload": { "code": 200 }
        });
        assert!(validate_json_against_schema(&schema, &good, SchemaLimits::default()).is_ok());

        // Fractional float `1.5` rejected by `integer`.
        let bad_int = json!({
            "id": "req-1",
            "count": 1.5,
            "mode": "fast",
            "tuple": ["head", 7]
        });
        assert!(matches!(
            validate_json_against_schema(&schema, &bad_int, SchemaLimits::default()),
            Err(SchemaGuardError::ValidationFailed { .. })
        ));

        // Additional property rejected when `additionalProperties: false`.
        let bad_extra = json!({
            "id": "req-1",
            "count": 1,
            "mode": "fast",
            "tuple": ["head", 7],
            "unexpected": true
        });
        assert!(matches!(
            validate_json_against_schema(&schema, &bad_extra, SchemaLimits::default()),
            Err(SchemaGuardError::ValidationFailed { .. })
        ));

        // `not` constraint rejects `"forbidden"`.
        let bad_not = json!({
            "id": "req-1",
            "count": 1,
            "mode": "fast",
            "tuple": ["head", 7],
            "payload": "forbidden"
        });
        assert!(matches!(
            validate_json_against_schema(&schema, &bad_not, SchemaLimits::default()),
            Err(SchemaGuardError::ValidationFailed { .. })
        ));

        // `oneOf` rejects when two branches match simultaneously.
        let dup_oneof = json!({
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                { "type": "integer", "maximum": 10 }
            ]
        });
        assert!(matches!(
            validate_json_against_schema(&dup_oneof, &json!(5), SchemaLimits::default()),
            Err(SchemaGuardError::ValidationFailed { .. })
        ));
        assert!(
            validate_json_against_schema(&dup_oneof, &json!(20), SchemaLimits::default()).is_ok()
        );
    }

    #[test]
    fn shared_dag_ref_is_allowed_and_validated() {
        let schema = json!({
            "definitions": {
                "coord": {
                    "type": "object",
                    "required": ["x", "y"],
                    "properties": {
                        "x": { "type": "number" },
                        "y": { "type": "number" }
                    },
                    "additionalProperties": false
                }
            },
            "type": "object",
            "required": ["start", "end"],
            "properties": {
                "start": { "$ref": "#/definitions/coord" },
                "end": { "$ref": "#/definitions/coord" }
            }
        });
        let valid = json!({
            "start": { "x": 1, "y": 2.5 },
            "end": { "x": -3, "y": 4 }
        });
        assert!(validate_json_against_schema(&schema, &valid, SchemaLimits::default()).is_ok());
    }

    #[test]
    fn projection_truncation_marks_truncated_and_fails_closed() {
        // 65 paths (within max_nodes = 512, exceeding default max_projection_entries = 64)
        // must set `truncated = true` and fail closed via `try_project_arguments_for_policy`
        // so `/etc/shadow` cannot be silently dropped past the 64-entry cap.
        let mut paths: Vec<Value> = (0..64)
            .map(|i| Value::String(format!("/000_{i:02}")))
            .collect();
        paths.push(Value::String("/etc/shadow".to_owned()));
        let args = json!({ "paths": paths });

        let limits = SchemaLimits::default();
        let projected = project_arguments_for_policy(&args, None, limits);
        assert!(projected.truncated);
        assert_eq!(projected.arg_paths.len(), limits.max_projection_entries);
        let err = try_project_arguments_for_policy(&args, None, limits)
            .expect_err("truncated path set must fail closed");
        assert!(matches!(err, SchemaGuardError::ProjectionTruncated { .. }));

        // Depth limit exceeded also marks truncated and fails closed.
        let mut deep = json!("/etc/passwd");
        for _ in 0..6 {
            deep = json!({ "n": deep });
        }
        let tight_depth = SchemaLimits {
            max_depth: 3,
            ..SchemaLimits::default()
        };
        assert!(project_arguments_for_policy(&deep, None, tight_depth).truncated);
        assert!(matches!(
            try_project_arguments_for_policy(&deep, None, tight_depth),
            Err(SchemaGuardError::ProjectionTruncated { .. })
        ));

        // Node limit exceeded also marks truncated and fails closed.
        let tight_nodes = SchemaLimits {
            max_nodes: 3,
            ..SchemaLimits::default()
        };
        let wide = json!({ "a": 1, "b": 2, "c": 3, "d": 4 });
        assert!(project_arguments_for_policy(&wide, None, tight_nodes).truncated);
        assert!(matches!(
            try_project_arguments_for_policy(&wide, None, tight_nodes),
            Err(SchemaGuardError::ProjectionTruncated { .. })
        ));

        // Oversized string value marks truncated and fails closed.
        let oversized = json!({ "note": "a".repeat(300) });
        assert!(project_arguments_for_policy(&oversized, None, limits).truncated);
        assert!(matches!(
            try_project_arguments_for_policy(&oversized, None, limits),
            Err(SchemaGuardError::ProjectionTruncated { .. })
        ));

        // Well-formed within-budget payload is NOT truncated.
        let ok = json!({ "path": "/workspace/ok.txt", "count": 5 });
        let ok_proj = try_project_arguments_for_policy(&ok, None, limits).expect("within bounds");
        assert!(!ok_proj.truncated);
    }

    #[test]
    fn whole_valued_f64_integers_sync_with_arg_min_and_max_int() {
        let schema = json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer" },
                "count": { "type": "integer" },
                "offset": { "type": "integer" },
                "ratio": { "type": "number" }
            }
        });
        let args = json!({
            "limit": 1,
            "count": 999999.0,
            "offset": -42.0,
            "ratio": 3.5
        });

        // Schema accepts whole-valued f64 as integer; projection must record identical bounds.
        validate_json_against_schema(&schema, &args, SchemaLimits::default())
            .expect("whole-valued f64 satisfies JSON Schema integer");
        let projected = try_project_arguments_for_policy(&args, None, SchemaLimits::default())
            .expect("projection succeeds");
        assert_eq!(projected.arg_min_int, -42);
        assert_eq!(projected.arg_max_int, 999_999);
    }

    #[test]
    fn percent_encoded_file_uri_normalizes_traversal_and_rejects_invalid_bytes() {
        assert_eq!(
            canonicalize_path("file:///workspace/%2e%2e/%2e%2e/etc/passwd"),
            Some("/etc/passwd".to_owned())
        );
        assert_eq!(
            canonicalize_path("file:///etc/%70asswd"),
            Some("/etc/passwd".to_owned())
        );
        assert_eq!(
            canonicalize_path("file://localhost/workspace/%2e%2e/%2e%2e/etc/passwd"),
            Some("/etc/passwd".to_owned())
        );
        assert_eq!(
            canonicalize_path("FILE://LOCALHOST/etc/%2f..%2fetc/%70asswd"),
            Some("/etc/passwd".to_owned())
        );

        let traversal_args = json!({
            "a": "file:///workspace/%2e%2e/%2e%2e/etc/passwd",
            "b": "file:///etc/%70asswd"
        });
        let projected =
            try_project_arguments_for_policy(&traversal_args, None, SchemaLimits::default())
                .expect("valid percent-encoded file:// URIs project cleanly");
        assert_eq!(projected.arg_paths, vec!["/etc/passwd".to_owned()]);

        // NUL bytes, invalid UTF-8, and malformed percent escapes fail closed.
        for invalid in [
            "file:///etc/passwd%00.txt",
            "file:///etc/%FF%FE",
            "file:///etc/%2",
            "file:///etc/%ZZ",
        ] {
            assert_eq!(
                canonicalize_path(invalid),
                None,
                "expected None for {invalid}"
            );
            let bad_args = json!({ "path": invalid });
            let p = project_arguments_for_policy(&bad_args, None, SchemaLimits::default());
            assert!(p.truncated, "expected truncated=true for {invalid}");
            assert!(matches!(
                try_project_arguments_for_policy(&bad_args, None, SchemaLimits::default()),
                Err(SchemaGuardError::ProjectionTruncated { .. })
            ));
        }
    }
}
