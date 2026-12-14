//! Frozen Phase 0 domain types mirroring `lean/DaemonSpec/Types.lean` and
//! `vectors/vector_schema.json` 1:1.

use serde::{Deserialize, Serialize};

pub type Did = u64;
pub type Hash = u64;
pub type Timestamp = u64;
pub type DistanceCm = u64;
pub type SeqNo = u64;
pub type Action = u64;
pub type ResourceMask = u64;

/// A single capability entry pairing an action identifier with a resource bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEntry {
    pub action: Action,
    pub resource_mask: ResourceMask,
}

/// Finite capability scope.
pub type Scope = Vec<ScopeEntry>;

/// Entry `child` is attenuated by `parent` iff actions match and every resource bit
/// in `child.resource_mask` is permitted by `parent.resource_mask`.
#[must_use]
pub const fn scope_entry_sub(child: ScopeEntry, parent: ScopeEntry) -> bool {
    child.action == parent.action
        && ((child.resource_mask & parent.resource_mask) == child.resource_mask)
}

/// Decidable capability attenuation relation mirroring `DaemonSpec.Scope.sub`.
#[must_use]
pub fn scope_sub(child: &[ScopeEntry], parent: &[ScopeEntry]) -> bool {
    child
        .iter()
        .all(|c| parent.iter().any(|p| scope_entry_sub(*c, *p)))
}

/// Security tier of an intent request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tier {
    Low,
    Medium,
    High,
}

impl Tier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

/// Canonical 16-variant `DenyReason` enum shared 1:1 with Lean 4 `DaemonSpec.DenyReason`,
/// `vectors/vector_schema.json`, and Cedar `PolicyReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DenyReason {
    InvalidSignature,
    EmptyOrMalformedChain,
    CyclicChain,
    ChainDepthExceeded,
    ExpiredDelegation,
    NotYetValid,
    ScopeEscalation,
    RevokedCid,
    RevokedIssuer,
    RevokedWitness,
    EquivocatingActor,
    InsufficientWitnessQuorum,
    WitnessOutOfRange,
    WitnessStale,
    MissingCausalAnchor,
    PolicyForbid,
}

impl DenyReason {
    pub const ALL: [Self; 16] = [
        Self::InvalidSignature,
        Self::EmptyOrMalformedChain,
        Self::CyclicChain,
        Self::ChainDepthExceeded,
        Self::ExpiredDelegation,
        Self::NotYetValid,
        Self::ScopeEscalation,
        Self::RevokedCid,
        Self::RevokedIssuer,
        Self::RevokedWitness,
        Self::EquivocatingActor,
        Self::InsufficientWitnessQuorum,
        Self::WitnessOutOfRange,
        Self::WitnessStale,
        Self::MissingCausalAnchor,
        Self::PolicyForbid,
    ];
}

/// Flat JSON decision kind matching `vector_schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecisionKind {
    Permit,
    Deny,
}

/// Total authorization decision mirroring `DaemonSpec.Decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    Permit,
    Deny(DenyReason),
}

impl Decision {
    #[must_use]
    pub const fn kind(self) -> DecisionKind {
        match self {
            Self::Permit => DecisionKind::Permit,
            Self::Deny(_) => DecisionKind::Deny,
        }
    }

    #[must_use]
    pub const fn deny_reason(self) -> Option<DenyReason> {
        match self {
            Self::Permit => None,
            Self::Deny(reason) => Some(reason),
        }
    }

    #[must_use]
    pub const fn is_permit(self) -> bool {
        matches!(self, Self::Permit)
    }
}

/// Symbolic signature matching `DaemonSpec.Sig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sig {
    pub signer: Did,
    pub payload_hash: Hash,
    pub tag: u64,
}

/// UCAN 1.0 attenuated delegation link (chains are ordered root-to-leaf).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delegation {
    pub cid: Hash,
    pub issuer: Did,
    pub audience: Did,
    pub scope: Scope,
    pub not_before: Timestamp,
    pub expiry: Timestamp,
    pub parent_cid: Option<Hash>,
    pub sig: Sig,
}

/// Physical co-presence proximity witness receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessReceipt {
    pub witness: Did,
    pub subject: Did,
    pub epoch_hash: Hash,
    pub distance_cm: DistanceCm,
    pub timestamp: Timestamp,
    pub sig: Sig,
}

/// Causal Merkle-DAG epoch header anchoring co-presence history.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochHeader {
    pub author: Did,
    pub seq: SeqNo,
    pub parents: Vec<Hash>,
    pub witness_countersigs: Vec<WitnessReceipt>,
    pub timestamp: Timestamp,
    pub root_hash: Hash,
    pub sig: Sig,
}

/// Cryptographic fault evidence of equivocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultEvidence {
    pub actor: Did,
    pub seq: SeqNo,
    pub root_hash1: Hash,
    pub root_hash2: Hash,
}

/// Incoming authorization intent request evaluated by `admit`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentRequest {
    pub request_id: u64,
    pub invoker: Did,
    pub tier: Tier,
    pub required_scope: Scope,
    pub now: Timestamp,
    pub chain: Vec<Delegation>,
    pub witnesses: Vec<WitnessReceipt>,
    pub causal_anchor: Option<Hash>,
    pub biometric_recent: bool,
    pub policy_forbid_flag: bool,
}

/// Local daemon verification state replicated via CRDT anti-entropy gossip.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeState {
    pub local_clock: Timestamp,
    pub revoked_cids: Vec<Hash>,
    pub revoked_dids: Vec<Did>,
    pub trusted_witnesses: Vec<Did>,
    pub known_epochs: Vec<EpochHeader>,
    pub equivocators: Vec<Did>,
    pub quorum_k: u64,
    pub max_chain_depth: u64,
    pub radius_cm: DistanceCm,
    pub max_witness_age_sec: Timestamp,
}

/// Structured deterministic audit receipt matching `vectors/vector_schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReceipt {
    pub request_id: u64,
    pub decision: DecisionKind,
    pub deny_reason: Option<DenyReason>,
    pub evaluated_at: Timestamp,
    pub verified_witness_count: u64,
    pub chain_depth: u64,
    pub causal_anchored: bool,
}

/// Symbolic oracle entry for golden vector suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleEntry {
    pub signer: Did,
    pub payload_hash: Hash,
}

/// Single Lean-exported golden test vector conforming to `vectors/vector_schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoldenVector {
    pub id: String,
    pub category: String,
    pub description: String,
    pub valid_signatures: Vec<OracleEntry>,
    pub state: NodeState,
    pub request: IntentRequest,
    pub expected_decision: DecisionKind,
    pub expected_deny_reason: Option<DenyReason>,
    pub expected_receipt: PolicyReceipt,
}

/// Top-level golden vector suite document conforming to `vectors/vector_schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoldenVectorSuite {
    pub schema_version: String,
    pub lean_toolchain: String,
    pub seed: u64,
    pub vector_count: usize,
    pub vectors: Vec<GoldenVector>,
}
