//! Frozen Phase 0 domain types mirroring `lean/DaemonSpec/Types.lean` and
//! `vectors/vector_schema.json` 1:1.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

pub type Did = u64;
pub type Timestamp = u64;
pub type DistanceCm = u64;
pub type SeqNo = u64;
pub type Action = u64;
pub type ResourceMask = u64;

/// Full 256-bit cryptographic/symbolic hash digest (`[u8; 32]`, big-endian wire/hex order)
/// mirroring Lean 4 `DaemonSpec.Hash` (`schemaVersion 4.0.0`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, std::hash::Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// All-zero 256-bit hash sentinel (`0000...0000`).
    pub const ZERO: Self = Self([0u8; 32]);

    /// Canonical 256-bit unit hash (`0000...0001`).
    pub const ONE: Self = Self::from_u64(1);

    /// Construct a 256-bit `Hash` from a `u64` placed in big-endian bytes `24..32`,
    /// matching Lean `Nat` 64-character lowercase hex encoding.
    #[must_use]
    pub const fn from_u64(v: u64) -> Self {
        let be = v.to_be_bytes();
        let mut bytes = [0u8; 32];
        bytes[24] = be[0];
        bytes[25] = be[1];
        bytes[26] = be[2];
        bytes[27] = be[3];
        bytes[28] = be[4];
        bytes[29] = be[5];
        bytes[30] = be[6];
        bytes[31] = be[7];
        Self(bytes)
    }

    /// Return `true` iff all 32 bytes are zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        let limbs = self.to_be_limbs();
        (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0
    }

    /// Split into four big-endian `u64` limbs (`bytes[0..8]`, `8..16`, `16..24`, `24..32`).
    #[must_use]
    pub const fn to_be_limbs(self) -> [u64; 4] {
        [
            u64::from_be_bytes([
                self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6],
                self.0[7],
            ]),
            u64::from_be_bytes([
                self.0[8], self.0[9], self.0[10], self.0[11], self.0[12], self.0[13], self.0[14],
                self.0[15],
            ]),
            u64::from_be_bytes([
                self.0[16], self.0[17], self.0[18], self.0[19], self.0[20], self.0[21], self.0[22],
                self.0[23],
            ]),
            u64::from_be_bytes([
                self.0[24], self.0[25], self.0[26], self.0[27], self.0[28], self.0[29], self.0[30],
                self.0[31],
            ]),
        ]
    }

    /// Pack four big-endian `u64` limbs into a 32-byte `Hash`.
    #[must_use]
    pub const fn from_be_limbs(limbs: [u64; 4]) -> Self {
        let b0 = limbs[0].to_be_bytes();
        let b1 = limbs[1].to_be_bytes();
        let b2 = limbs[2].to_be_bytes();
        let b3 = limbs[3].to_be_bytes();
        Self([
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3],
            b1[4], b1[5], b1[6], b1[7], b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7],
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
        ])
    }

    /// Return the raw 32-byte digest slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Format as an exact 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(self) -> String {
        crate::crypto::encode_hex(&self.0)
    }

    /// Parse an exact 64-character lowercase hexadecimal string (`^[0-9a-f]{64}$`).
    pub fn from_hex(hex: &str) -> Result<Self, crate::crypto::CryptoError> {
        if hex.len() != 64 {
            return Err(crate::crypto::CryptoError::InvalidHex(format!(
                "expected 64 lowercase hex chars, got {} bytes",
                hex.len()
            )));
        }
        let raw = hex.as_bytes();
        let mut out = [0u8; 32];
        for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
            let hi = lower_hex_nibble(hi_b)?;
            let lo = lower_hex_nibble(lo_b)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn lower_hex_nibble(b: u8) -> Result<u8, crate::crypto::CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        other => Err(crate::crypto::CryptoError::InvalidHex(format!(
            "invalid lowercase hex character byte 0x{other:02x}"
        ))),
    }
}

impl From<[u8; 32]> for Hash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Hash> for [u8; 32] {
    fn from(hash: Hash) -> Self {
        hash.0
    }
}

impl From<crate::crypto::Cid> for Hash {
    fn from(cid: crate::crypto::Cid) -> Self {
        Self(cid.0)
    }
}

impl AsRef<[u8; 32]> for Hash {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            struct HexHashVisitor;

            impl de::Visitor<'_> for HexHashVisitor {
                type Value = Hash;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a 64-character lowercase hexadecimal string")
                }

                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Hash::from_hex(v).map_err(E::custom)
                }
            }

            deserializer.deserialize_str(HexHashVisitor)
        } else {
            struct BytesHashVisitor;

            impl<'de> de::Visitor<'de> for BytesHashVisitor {
                type Value = Hash;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a 32-byte sequence")
                }

                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    let arr: [u8; 32] = v
                        .try_into()
                        .map_err(|_| E::invalid_length(v.len(), &"exactly 32 bytes"))?;
                    Ok(Hash(arr))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 32];
                    for (i, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(33, &"exactly 32 bytes"));
                    }
                    Ok(Hash(out))
                }
            }

            deserializer.deserialize_bytes(BytesHashVisitor)
        }
    }
}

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

/// Canonical 23-variant `DenyReason` enum shared 1:1 with Lean 4 `DaemonSpec.DenyReason`,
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
    RootEpochRollback,
    RootEquivocation,
    RecoveryPending,
    StaleRootManifest,
}

impl DenyReason {
    pub const ALL: [Self; 23] = [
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
        Self::RootEpochRollback,
        Self::RootEquivocation,
        Self::RecoveryPending,
        Self::StaleRootManifest,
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
            Self::RootEpochRollback => "RootEpochRollback",
            Self::RootEquivocation => "RootEquivocation",
            Self::RecoveryPending => "RecoveryPending",
            Self::StaleRootManifest => "StaleRootManifest",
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

/// Default checkpoint-epoch recovery challenge window (~3 days of hourly epochs).
pub const DEFAULT_RECOVERY_DELAY_EPOCHS: u64 = 72;

/// Default checkpoint-epoch cooldown enforced after a root-signed recovery veto.
pub const DEFAULT_VETO_COOLDOWN_EPOCHS: u64 = 24;

/// Guardian class enforcing mixed `Human` + `Device` recovery quorums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuardianClass {
    Human,
    Device,
}

impl GuardianClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::Device => "Device",
        }
    }
}

/// Enrolled recovery guardian entry pairing a guardian DID with its `GuardianClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianEntry {
    pub did: Did,
    pub gclass: GuardianClass,
}

/// Signed owner-root manifest pinning the active root key, mandatory non-zero
/// pre-committed successor commitment, explicit carried-forward device DIDs,
/// enrolled guardian set, and checkpoint-based recovery parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootManifest {
    pub epoch: u64,
    pub root_did: Did,
    pub manifest_hash: Hash,
    pub prev_manifest_hash: Option<Hash>,
    pub successor_commitment: Hash,
    pub guardians: Vec<GuardianEntry>,
    pub guardian_threshold: u64,
    pub carried_devices: Vec<Did>,
    pub recovery_delay_epochs: u64,
    pub veto_cooldown_epochs: u64,
    pub sig: Sig,
}

/// Signed guardian approval binding a guardian DID to a target recovery manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianApproval {
    pub guardian: Did,
    pub target_epoch: u64,
    pub target_manifest_hash: Hash,
    pub sig: Sig,
}

/// Owner-root rotation transition mirroring `DaemonSpec.RootTransition`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RootTransition {
    SuccessorReveal {
        prev_epoch: u64,
        new_manifest: RootManifest,
        revealed_key: Did,
        prev_root_sig: Sig,
    },
    GuardianRecovery {
        prev_epoch: u64,
        new_manifest: RootManifest,
        approvals: Vec<GuardianApproval>,
        initiated_at_epoch: u64,
        completed_at_epoch: u64,
        vetoed: bool,
    },
}

impl RootTransition {
    #[must_use]
    pub const fn target_manifest(&self) -> &RootManifest {
        match self {
            Self::SuccessorReveal { new_manifest, .. }
            | Self::GuardianRecovery { new_manifest, .. } => new_manifest,
        }
    }
}

/// Signed veto from the active owner-root cancelling a pending guardian recovery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryVeto {
    pub root_did: Did,
    pub epoch: u64,
    pub target_manifest_hash: Hash,
    pub veto_checkpoint_epoch: u64,
    pub sig: Sig,
}

/// Cryptographic fault evidence of root manifest equivocation or a vetoed recovery event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootFaultEvidence {
    pub epoch: u64,
    pub manifest_hash1: Hash,
    pub manifest_hash2: Hash,
    pub root_did: Did,
}

/// Owner-root verification state projection mirroring `DaemonSpec.RootState`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootState {
    pub active_root_epoch: u64,
    pub active_manifest_hash: Hash,
    pub active_successor_commitment: Hash,
    pub root_equivocated: bool,
    pub recovery_pending: bool,
    pub recovery_start_epoch: u64,
    pub recovery_delay_epochs: u64,
    pub current_checkpoint_epoch: u64,
    pub last_veto_epoch: Option<u64>,
    pub veto_cooldown_epochs: u64,
    pub known_root_manifests: Vec<RootManifest>,
}

impl Default for RootState {
    fn default() -> Self {
        Self {
            active_root_epoch: 0,
            active_manifest_hash: Hash::ZERO,
            active_successor_commitment: Hash::ZERO,
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
            current_checkpoint_epoch: 0,
            last_veto_epoch: None,
            veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
            known_root_manifests: Vec::new(),
        }
    }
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
    pub intent_root_epoch: u64,
    pub manifest_epoch: u64,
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
    pub active_root_epoch: u64,
    pub active_manifest_hash: Hash,
    pub active_successor_commitment: Hash,
    pub root_equivocated: bool,
    pub recovery_pending: bool,
    pub recovery_start_epoch: u64,
    pub recovery_delay_epochs: u64,
    pub current_checkpoint_epoch: u64,
    pub last_veto_epoch: Option<u64>,
    pub veto_cooldown_epochs: u64,
    pub known_root_manifests: Vec<RootManifest>,
}

impl NodeState {
    /// Project the owner-root fields of this `NodeState` into a `RootState`.
    #[must_use]
    pub fn root_state(&self) -> RootState {
        RootState {
            active_root_epoch: self.active_root_epoch,
            active_manifest_hash: self.active_manifest_hash,
            active_successor_commitment: self.active_successor_commitment,
            root_equivocated: self.root_equivocated,
            recovery_pending: self.recovery_pending,
            recovery_start_epoch: self.recovery_start_epoch,
            recovery_delay_epochs: self.recovery_delay_epochs,
            current_checkpoint_epoch: self.current_checkpoint_epoch,
            last_veto_epoch: self.last_veto_epoch,
            veto_cooldown_epochs: self.veto_cooldown_epochs,
            known_root_manifests: self.known_root_manifests.clone(),
        }
    }

    /// Overwrite the owner-root fields of this `NodeState` from a `RootState`.
    pub fn apply_root_state(&mut self, rs: RootState) {
        self.active_root_epoch = rs.active_root_epoch;
        self.active_manifest_hash = rs.active_manifest_hash;
        self.active_successor_commitment = rs.active_successor_commitment;
        self.root_equivocated = rs.root_equivocated;
        self.recovery_pending = rs.recovery_pending;
        self.recovery_start_epoch = rs.recovery_start_epoch;
        self.recovery_delay_epochs = rs.recovery_delay_epochs;
        self.current_checkpoint_epoch = rs.current_checkpoint_epoch;
        self.last_veto_epoch = rs.last_veto_epoch;
        self.veto_cooldown_epochs = rs.veto_cooldown_epochs;
        self.known_root_manifests = rs.known_root_manifests;
    }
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
pub const VECTOR_SCHEMA_VERSION: &str = "4.0.0";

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
