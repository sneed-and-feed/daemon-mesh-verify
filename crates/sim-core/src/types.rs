//! Frozen Phase 0 domain types mirroring `lean/DaemonSpec/Types.lean` and
//! `vectors/vector_schema.json` 1:1.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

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

/// Canonical 19-variant `DenyReason` enum shared 1:1 with Lean 4 `DaemonSpec.DenyReason`,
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
    MissingUserPresence,
    InvalidUserPresence,
    StaleUserPresence,
    PolicyForbid,
}

impl DenyReason {
    pub const ALL: [Self; 19] = [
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
        Self::MissingUserPresence,
        Self::InvalidUserPresence,
        Self::StaleUserPresence,
        Self::PolicyForbid,
    ];

    /// Canonical string identifier matching `DaemonSpec.DenyReason.toCanonicalString`
    /// and `vectors/vector_schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSignature => "InvalidSignature",
            Self::EmptyOrMalformedChain => "EmptyOrMalformedChain",
            Self::CyclicChain => "CyclicChain",
            Self::ChainDepthExceeded => "ChainDepthExceeded",
            Self::ExpiredDelegation => "ExpiredDelegation",
            Self::NotYetValid => "NotYetValid",
            Self::ScopeEscalation => "ScopeEscalation",
            Self::RevokedCid => "RevokedCid",
            Self::RevokedIssuer => "RevokedIssuer",
            Self::RevokedWitness => "RevokedWitness",
            Self::EquivocatingActor => "EquivocatingActor",
            Self::InsufficientWitnessQuorum => "InsufficientWitnessQuorum",
            Self::WitnessOutOfRange => "WitnessOutOfRange",
            Self::WitnessStale => "WitnessStale",
            Self::MissingCausalAnchor => "MissingCausalAnchor",
            Self::MissingUserPresence => "MissingUserPresence",
            Self::InvalidUserPresence => "InvalidUserPresence",
            Self::StaleUserPresence => "StaleUserPresence",
            Self::PolicyForbid => "PolicyForbid",
        }
    }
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

/// Signed hardware/passkey user-presence attestation bound to an intent challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPresenceAttestation {
    pub authenticator: Did,
    pub subject: Did,
    pub challenge_hash: Hash,
    pub attested_at: Timestamp,
    pub user_verified: bool,
    pub sig: Sig,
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
    pub intent_challenge_hash: Hash,
    pub presence: Option<UserPresenceAttestation>,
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
    pub trusted_authenticators: Vec<Did>,
    pub known_epochs: Vec<EpochHeader>,
    pub equivocators: Vec<Did>,
    pub quorum_k: u64,
    pub max_chain_depth: u64,
    pub radius_cm: DistanceCm,
    pub max_witness_age_sec: Timestamp,
    pub max_presence_age_sec: Timestamp,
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

/// Expected golden vector contract schema version from `vectors/vector_schema.json`.
pub const VECTOR_SCHEMA_VERSION: &str = "2.0.0";

/// Expected Lean 4 toolchain string from `vectors/vector_schema.json`.
pub const EXPECTED_LEAN_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

/// Errors returned while loading or validating Lean-exported golden vector suites.
#[derive(Debug, Error)]
pub enum VectorError {
    #[error("I/O error reading golden vector suite: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error in golden vector suite: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported vector schemaVersion '{0}'; expected '{VECTOR_SCHEMA_VERSION}'")]
    InvalidSchemaVersion(String),
    #[error("unexpected leanToolchain '{0}'; expected '{EXPECTED_LEAN_TOOLCHAIN}'")]
    InvalidLeanToolchain(String),
    #[error("vectorCount ({declared}) does not match vectors.len() ({actual})")]
    VectorCountMismatch { declared: usize, actual: usize },
    #[error("vector '{id}' has invalid category '{category}'; expected 'boundary' or 'fuzz'")]
    InvalidCategory { id: String, category: String },
    #[error("vector at index {0} has an empty id")]
    EmptyVectorId(usize),
}

impl GoldenVector {
    /// Evaluate this vector through `sim-core`'s `PolicyKernel` mirror.
    #[must_use]
    pub fn evaluate(&self) -> PolicyReceipt {
        let oracle = crate::dolev_yao::ListOracle::new(self.valid_signatures.clone());
        crate::kernel::evaluate_intent(&oracle, &self.state, &self.request)
    }
}

impl GoldenVectorSuite {
    /// Parse and validate a `GoldenVectorSuite` JSON string against `vectors/vector_schema.json`.
    pub fn from_json_str(json: &str) -> Result<Self, VectorError> {
        let suite: Self = serde_json::from_str(json)?;
        suite.validate_contract()?;
        Ok(suite)
    }

    /// Load, parse, and validate a `GoldenVectorSuite` from disk.
    pub fn from_file(path: &Path) -> Result<Self, VectorError> {
        let json = std::fs::read_to_string(path)?;
        Self::from_json_str(&json)
    }

    /// Verify schema-level invariants declared in `vectors/vector_schema.json`.
    pub fn validate_contract(&self) -> Result<(), VectorError> {
        if self.schema_version != VECTOR_SCHEMA_VERSION {
            return Err(VectorError::InvalidSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.lean_toolchain != EXPECTED_LEAN_TOOLCHAIN {
            return Err(VectorError::InvalidLeanToolchain(
                self.lean_toolchain.clone(),
            ));
        }
        if self.vector_count != self.vectors.len() {
            return Err(VectorError::VectorCountMismatch {
                declared: self.vector_count,
                actual: self.vectors.len(),
            });
        }
        for (idx, vec) in self.vectors.iter().enumerate() {
            if vec.id.is_empty() {
                return Err(VectorError::EmptyVectorId(idx));
            }
            if vec.category != "boundary" && vec.category != "fuzz" {
                return Err(VectorError::InvalidCategory {
                    id: vec.id.clone(),
                    category: vec.category.clone(),
                });
            }
        }
        Ok(())
    }
}
