//! Typed A2A v1.0 `AgentCard` and JSON-RPC 2.0 `JsonRpcIntentFrame` framing
//! with strict schema and parameter validation.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::cbor::{WireError, from_dag_cbor, to_dag_cbor};
use crate::crypto::Cid;
use crate::crypto::{
    CryptoError, DOMAIN_AGENT_CARD, DaemonKeypair, SignedDelegation, verifying_key_from_hex,
};
use crate::types::{Delegation, Did, Hash, PolicyReceipt, Tier, WitnessReceipt};

/// Canonical A2A protocol version advertised on `AgentCard`.
pub const A2A_PROTOCOL_VERSION: &str = "1.0";

/// Required JSON-RPC version string for `JsonRpcIntentFrame`.
pub const JSONRPC_VERSION: &str = "2.0";

/// Errors produced during A2A `AgentCard` or JSON-RPC 2.0 frame validation.
#[derive(Debug, Error)]
pub enum A2aError {
    #[error("unsupported A2A protocol version '{0}'; expected '1.0'")]
    InvalidProtocolVersion(String),
    #[error("invalid AgentCard public key: {0}")]
    InvalidPublicKey(#[from] CryptoError),
    #[error("AgentCard must advertise at least one method capability")]
    EmptyMethods,
    #[error("invalid method name '{0}'")]
    InvalidMethodName(String),
    #[error("duplicate advertised method '{0}' in AgentCard")]
    DuplicateMethod(String),
    #[error("empty param_schema_id for method '{0}'")]
    EmptyParamSchemaId(String),
    #[error("invalid jsonrpc version '{0}'; expected '2.0'")]
    InvalidJsonRpcVersion(String),
    #[error("method '{0}' is not advertised on target AgentCard")]
    UnadvertisedMethod(String),
    #[error("JSON-RPC params must be a JSON object")]
    ParamsNotObject,
    #[error("missing required parameter '{0}'")]
    MissingRequiredParam(String),
    #[error("unexpected parameter '{0}' not allowed by schema")]
    UnexpectedParam(String),
    #[error("parameter '{key}' value {value} outside allowed bounds [{min}, {max}]")]
    ParamOutOfBounds {
        key: String,
        value: f64,
        min: f64,
        max: f64,
    },
    #[error("parameter '{0}' must be a finite number")]
    ParamNotFiniteNumber(String),
    #[error("capability_chain_cbor must be non-empty valid DAG-CBOR: {0}")]
    InvalidCapabilityChainCbor(#[from] WireError),
    #[error("capability_chain_cbor is empty")]
    EmptyCapabilityChain,
    #[error("history_merkle_root is required for {0:?} tier method '{1}'")]
    MissingHistoryMerkleRoot(Tier, String),
    #[error(
        "attached policy_receipt.request_id ({receipt_id}) does not match frame id ({frame_id})"
    )]
    ReceiptRequestIdMismatch { receipt_id: u64, frame_id: u64 },
}

fn is_valid_method_name(method: &str) -> bool {
    !method.is_empty()
        && !method.starts_with("rpc.")
        && method.len() <= 128
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
}

/// Inclusive finite numeric range constraint for a typed JSON-RPC parameter.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NumericBound {
    pub min: f64,
    pub max: f64,
}

/// Strict typed parameter schema for A2A intent methods (backs `OutOfBoundsIntent` validation).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParamSchema {
    pub schema_id: String,
    pub required_keys: Vec<String>,
    pub numeric_bounds: BTreeMap<String, NumericBound>,
    pub allow_additional_properties: bool,
}

impl ParamSchema {
    /// Validate a JSON-RPC `params` value against this schema.
    pub fn validate(&self, params: &Value) -> Result<(), A2aError> {
        let Some(obj) = params.as_object() else {
            return Err(A2aError::ParamsNotObject);
        };

        for req in &self.required_keys {
            if !obj.contains_key(req) {
                return Err(A2aError::MissingRequiredParam(req.clone()));
            }
        }

        if !self.allow_additional_properties {
            for key in obj.keys() {
                let allowed = self.required_keys.iter().any(|k| k == key)
                    || self.numeric_bounds.contains_key(key);
                if !allowed {
                    return Err(A2aError::UnexpectedParam(key.clone()));
                }
            }
        }

        for (key, bound) in &self.numeric_bounds {
            if let Some(val) = obj.get(key) {
                let Some(n) = val.as_f64() else {
                    return Err(A2aError::ParamNotFiniteNumber(key.clone()));
                };
                if !n.is_finite() {
                    return Err(A2aError::ParamNotFiniteNumber(key.clone()));
                }
                if n < bound.min || n > bound.max {
                    return Err(A2aError::ParamOutOfBounds {
                        key: key.clone(),
                        value: n,
                        min: bound.min,
                        max: bound.max,
                    });
                }
            }
        }

        Ok(())
    }
}

/// Single advertised intent method on an A2A v1.0 `AgentCard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MethodCapability {
    pub method: String,
    pub required_tier: Tier,
    pub param_schema_id: String,
}

/// A2A v1.0 local daemon advertisement card (cloud-optional).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCard {
    pub did: Did,
    pub public_key_hex: String,
    pub protocol_version: String,
    pub methods: Vec<MethodCapability>,
}

impl AgentCard {
    /// Construct a validated A2A v1.0 `AgentCard` from a `DaemonKeypair` and method list.
    pub fn from_keypair(
        keypair: &DaemonKeypair,
        methods: Vec<MethodCapability>,
    ) -> Result<Self, A2aError> {
        let card = Self {
            did: keypair.did(),
            public_key_hex: keypair.public_key_hex(),
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
            methods,
        };
        card.validate()?;
        Ok(card)
    }

    /// Compute the deterministic 32-byte BLAKE3 Content Identifier (CID) of this `AgentCard`.
    pub fn card_cid(&self) -> Result<Cid, WireError> {
        Cid::of_dag_cbor(DOMAIN_AGENT_CARD, self)
    }

    /// Parse the advertised Ed25519 verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
        verifying_key_from_hex(&self.public_key_hex)
    }

    /// Look up an advertised method capability by name.
    #[must_use]
    pub fn find_method(&self, method: &str) -> Option<&MethodCapability> {
        self.methods.iter().find(|m| m.method == method)
    }

    /// Perform strict A2A v1.0 schema validation on this `AgentCard`.
    pub fn validate(&self) -> Result<(), A2aError> {
        if self.protocol_version != A2A_PROTOCOL_VERSION {
            return Err(A2aError::InvalidProtocolVersion(
                self.protocol_version.clone(),
            ));
        }
        let _vk = self.verifying_key()?;
        if self.methods.is_empty() {
            return Err(A2aError::EmptyMethods);
        }
        let mut seen = BTreeSet::new();
        for cap in &self.methods {
            if !is_valid_method_name(&cap.method) {
                return Err(A2aError::InvalidMethodName(cap.method.clone()));
            }
            if !seen.insert(cap.method.as_str()) {
                return Err(A2aError::DuplicateMethod(cap.method.clone()));
            }
            if cap.param_schema_id.trim().is_empty() {
                return Err(A2aError::EmptyParamSchemaId(cap.method.clone()));
            }
        }
        Ok(())
    }
}

/// Typed A2A v1.0 JSON-RPC 2.0 intent invocation envelope carrying attenuated
/// capability chain bytes (DAG-CBOR), proximity witness bundle, causal history
/// anchor, and optional attached policy receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRpcIntentFrame {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    pub params: Value,
    pub capability_chain_cbor: Vec<u8>,
    pub witness_bundle: Vec<WitnessReceipt>,
    pub history_merkle_root: Option<Hash>,
    pub policy_receipt: Option<PolicyReceipt>,
}

impl JsonRpcIntentFrame {
    /// Construct a JSON-RPC 2.0 intent frame with a DAG-CBOR-encoded cryptographic delegation chain.
    pub fn new_with_signed_chain(
        id: u64,
        method: impl Into<String>,
        params: Value,
        chain: &[SignedDelegation],
        witness_bundle: Vec<WitnessReceipt>,
        history_merkle_root: Option<Hash>,
        policy_receipt: Option<PolicyReceipt>,
    ) -> Result<Self, WireError> {
        let capability_chain_cbor = to_dag_cbor(chain)?;
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
            capability_chain_cbor,
            witness_bundle,
            history_merkle_root,
            policy_receipt,
        })
    }

    /// Construct a JSON-RPC 2.0 intent frame with a DAG-CBOR-encoded symbolic delegation chain.
    pub fn new_with_symbolic_chain(
        id: u64,
        method: impl Into<String>,
        params: Value,
        chain: &[Delegation],
        witness_bundle: Vec<WitnessReceipt>,
        history_merkle_root: Option<Hash>,
        policy_receipt: Option<PolicyReceipt>,
    ) -> Result<Self, WireError> {
        let capability_chain_cbor = to_dag_cbor(chain)?;
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
            capability_chain_cbor,
            witness_bundle,
            history_merkle_root,
            policy_receipt,
        })
    }

    /// Decode `capability_chain_cbor` as a cryptographic `Vec<SignedDelegation>`.
    pub fn decode_signed_chain(&self) -> Result<Vec<SignedDelegation>, WireError> {
        from_dag_cbor(&self.capability_chain_cbor)
    }

    /// Decode `capability_chain_cbor` as a symbolic `Vec<Delegation>`.
    pub fn decode_symbolic_chain(&self) -> Result<Vec<Delegation>, WireError> {
        from_dag_cbor(&self.capability_chain_cbor)
    }

    /// Validate structural JSON-RPC 2.0 envelope invariants.
    pub fn validate_envelope(&self) -> Result<(), A2aError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(A2aError::InvalidJsonRpcVersion(self.jsonrpc.clone()));
        }
        if !is_valid_method_name(&self.method) {
            return Err(A2aError::InvalidMethodName(self.method.clone()));
        }
        if !self.params.is_object() {
            return Err(A2aError::ParamsNotObject);
        }
        if self.capability_chain_cbor.is_empty() {
            return Err(A2aError::EmptyCapabilityChain);
        }
        // Verify capability_chain_cbor is well-formed DAG-CBOR without trailing bytes.
        let _: ciborium::Value = from_dag_cbor(&self.capability_chain_cbor)?;
        if let Some(receipt) = self.policy_receipt
            && receipt.request_id != self.id
        {
            return Err(A2aError::ReceiptRequestIdMismatch {
                receipt_id: receipt.request_id,
                frame_id: self.id,
            });
        }
        Ok(())
    }

    /// Validate this frame against an advertised `AgentCard` and optional `ParamSchema`.
    pub fn validate_against_card<'a>(
        &self,
        card: &'a AgentCard,
        param_schema: Option<&ParamSchema>,
    ) -> Result<&'a MethodCapability, A2aError> {
        card.validate()?;
        self.validate_envelope()?;

        let cap = card
            .find_method(&self.method)
            .ok_or_else(|| A2aError::UnadvertisedMethod(self.method.clone()))?;

        if matches!(cap.required_tier, Tier::Medium | Tier::High)
            && self.history_merkle_root.is_none()
        {
            return Err(A2aError::MissingHistoryMerkleRoot(
                cap.required_tier,
                self.method.clone(),
            ));
        }

        if let Some(schema) = param_schema {
            schema.validate(&self.params)?;
        }

        Ok(cap)
    }

    /// Compute the serialized JSON-RPC 2.0 byte length of this frame for wire-budget benchmarks.
    pub fn encoded_json_len(&self) -> Result<usize, serde_json::Error> {
        serde_json::to_vec(self).map(|v| v.len())
    }
}
