//! Frozen Phase 0 A2A v1.0 `AgentCard` and JSON-RPC 2.0 `JsonRpcIntentFrame` types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{Did, Hash, PolicyReceipt, Tier, WitnessReceipt};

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
