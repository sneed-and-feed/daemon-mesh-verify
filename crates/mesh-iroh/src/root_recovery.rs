//! Owner-root epoch rotation, pre-committed successor reveal, mixed-class guardian-quorum
//! recovery, active-root veto burn & cooldown, root equivocation lock, and split-brain
//! partition healing.
//!
//! All state structures strictly use `BTreeMap` / `BTreeSet` (zero `HashMap`/`HashSet`),
//! all recovery delays and veto cooldowns are measured strictly in monotonic checkpoint epochs
//! (zero wall clock), and lock acquisition strictly follows the crate-wide lock hierarchy:
//! `state` -> `registry` -> `rotation_ledger` -> `root_ledger` -> `gossip_key_ring` -> `cache`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sim_core::{
    AgileKeypair, Cid, CryptoError, DaemonKeypair, DenyReason, Did, GuardianClass, Hash,
    KeyRegistry, NodeState, PublicKeyMaterial, RootFaultEvidence, SigAlg, SignatureMaterial,
    SignedGuardianApproval, SignedRecoveryVeto, WireError, blake3_cid, to_dag_cbor, verify_agile,
    verify_successor_commitment_agile,
};
use thiserror::Error;

use crate::cache::CidCache;
use crate::enrollment::{
    EnrollmentError, RootTrustManifest, VerifiedTrustManifest, reconstruct_agile_pubkey,
    split_agile_pubkey, split_agile_signature,
};
use crate::gossip::GossipKeyRing;
use crate::rotation::KeyRotationLedger;

/// Canonical domain separation prefix for signing `RootSuccessorRotation` transitions.
pub const DOMAIN_ROOT_SUCCESSOR_ROTATION: &[u8] = b"daemon-mesh/root-successor-rotation/v1";

mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes"))
    }
}

mod serde_bytes_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 64 signature bytes"))
    }
}

mod serde_opt_bytes_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        opt: &Option<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_some(&serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 64]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let arr: [u8; 64] = buf.as_slice().try_into().map_err(|_| {
                    serde::de::Error::invalid_length(buf.len(), &"exactly 64 signature bytes")
                })?;
                Ok(Some(arr))
            }
        }
    }
}

/// Errors returned while validating or applying owner-root rotation, recovery, veto,
/// equivocation, or partition-healing transitions.
#[derive(Debug, Error)]
pub enum RootRecoveryError {
    #[error("DAG-CBOR codec error in root recovery: {0}")]
    Wire(#[from] WireError),
    #[error("cryptographic verification error in root recovery: {0}")]
    Crypto(#[from] CryptoError),
    #[error("manifest verification error in root recovery: {0}")]
    Enrollment(#[from] EnrollmentError),
    #[error("owner-root is frozen due to equivocation (DenyReason::RootEquivocation)")]
    RootEquivocated,
    #[error(
        "root epoch rollback rejected: provided epoch {provided_epoch} < active epoch {active_epoch}"
    )]
    EpochRollback {
        active_epoch: u64,
        provided_epoch: u64,
    },
    #[error("invalid target root epoch {provided_epoch}: expected {expected_epoch}")]
    InvalidTargetEpoch {
        expected_epoch: u64,
        provided_epoch: u64,
    },
    #[error("previous manifest CID mismatch in root transition")]
    PrevManifestCidMismatch,
    #[error("manifest root_did_bytes topic tag does not match active mesh")]
    MeshTopicMismatch,
    #[error("mandatory non-zero next_successor_commitment is missing or mismatched")]
    InvalidSuccessorCommitment,
    #[error("revealed successor_pubkey does not open active BLAKE3 successor_commitment")]
    SuccessorCommitmentMismatch,
    #[error("revealed successor_pubkey does not match new_manifest.root_pubkey")]
    SuccessorPubkeyMismatch,
    #[error("invalid Ed25519 public key in root transition: {0}")]
    InvalidPublicKey(String),
    #[error("guardian recovery is not configured on active manifest")]
    NoGuardiansConfigured,
    #[error("a guardian recovery proposal is already pending")]
    RecoveryAlreadyPending,
    #[error("no pending guardian recovery to finalize or veto")]
    NoPendingRecovery,
    #[error("guardian recovery attempt was previously burned by an active-root veto")]
    RecoveryAttemptBurned { manifest_cid: Cid },
    #[error(
        "veto cooldown active: last_veto={last_veto_epoch}, cooldown={cooldown_epochs}, current={current_epoch}"
    )]
    VetoCooldownActive {
        last_veto_epoch: u64,
        cooldown_epochs: u64,
        current_epoch: u64,
    },
    #[error(
        "initiated checkpoint epoch {provided} exceeds node current checkpoint epoch {current}"
    )]
    FutureCheckpointEpoch { provided: u64, current: u64 },
    #[error("checkpoint epoch regression rejected: provided {provided} < current {current}")]
    CheckpointEpochRegression { current: u64, provided: u64 },
    #[error("insufficient verified guardian quorum: got {verified}, need {required}")]
    InsufficientGuardianQuorum { verified: u64, required: u64 },
    #[error(
        "guardian recovery quorum must include both Human and Device guardians (has_human={has_human}, has_device={has_device})"
    )]
    HomogeneousGuardianQuorum { has_human: bool, has_device: bool },
    #[error(
        "recovery challenge delay has not elapsed: current={current_epoch}, ready_at={ready_at_epoch}"
    )]
    RecoveryDelayNotElapsed {
        current_epoch: u64,
        ready_at_epoch: u64,
    },
    #[error("recovery challenge window has already elapsed; late veto rejected")]
    ChallengeWindowElapsed,
    #[error("recovery veto signer/epoch/target does not match active root and pending proposal")]
    InvalidVetoTarget,
    #[error(
        "higher-epoch manifest requires an authenticated RootSuccessorRotation or elapsed GuardianRecoveryProposal"
    )]
    UnauthenticatedRootTransition,
    #[error("same-epoch manifest does not originate from a recognized root authority")]
    UntrustedRootManifest,
    #[error("internal lock poisoned while applying root recovery update")]
    LockPoisoned,
}

impl RootRecoveryError {
    /// Map rollback and equivocation errors to canonical `sim_core::DenyReason` where applicable.
    #[must_use]
    pub const fn to_deny_reason(&self) -> Option<DenyReason> {
        match self {
            Self::RootEquivocated => Some(DenyReason::RootEquivocation),
            Self::EpochRollback { .. } => Some(DenyReason::RootEpochRollback),
            Self::RecoveryDelayNotElapsed { .. } => Some(DenyReason::RecoveryPending),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SuccessorRotationSigningBody {
    prev_epoch: u64,
    prev_manifest_cid: Cid,
    #[serde(with = "serde_bytes_32")]
    successor_pubkey: [u8; 32],
    next_successor_commitment: Cid,
    new_manifest_cid: Cid,
    new_root_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_pubkey: Option<PublicKeyMaterial>,
}

/// Instant pre-committed owner-root successor rotation (`0` checkpoint delay).
///
/// Reveals `successor_pubkey` (and optional `pq_pubkey`) opening the active manifest's
/// mandatory BLAKE3 `successor_commitment`, carries a fresh non-zero `next_successor_commitment`
/// and fully verified `new_manifest` (with rotated `mesh_gossip_key` and explicit
/// re-signed `EnrollmentRecord` carry-forward), signed by the successor key and
/// optionally counter-signed by the retiring root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootSuccessorRotation {
    pub prev_epoch: u64,
    pub prev_manifest_cid: Cid,
    #[serde(with = "serde_bytes_32")]
    pub successor_pubkey: [u8; 32],
    pub next_successor_commitment: Cid,
    pub new_manifest: RootTrustManifest,
    #[serde(with = "serde_bytes_64")]
    pub sig_by_successor: [u8; 64],
    #[serde(with = "serde_opt_bytes_64")]
    pub sig_by_prev_root: Option<[u8; 64]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<PublicKeyMaterial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_by_successor: Option<SignatureMaterial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_by_prev_root: Option<SignatureMaterial>,
}

impl RootSuccessorRotation {
    fn signing_material(
        prev_epoch: u64,
        prev_manifest_cid: Cid,
        successor_pubkey: [u8; 32],
        next_successor_commitment: Cid,
        new_manifest: &RootTrustManifest,
        pq_pubkey: Option<&PublicKeyMaterial>,
    ) -> Result<(Cid, Vec<u8>), RootRecoveryError> {
        let new_manifest_cid = new_manifest.manifest_cid()?;
        let body = SuccessorRotationSigningBody {
            prev_epoch,
            prev_manifest_cid,
            successor_pubkey,
            next_successor_commitment,
            new_manifest_cid,
            new_root_epoch: new_manifest.root_epoch,
            pq_pubkey: pq_pubkey.cloned(),
        };
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_ROOT_SUCCESSOR_ROTATION, &body_cbor);
        Ok((cid, body_cbor))
    }

    /// Sign an instant pre-committed successor rotation with classic Ed25519 `successor_keypair`.
    pub fn sign(
        successor_keypair: &DaemonKeypair,
        prev_epoch: u64,
        prev_manifest_cid: Cid,
        new_manifest: RootTrustManifest,
    ) -> Result<Self, RootRecoveryError> {
        if new_manifest.successor_commitment.0 == [0u8; 32] {
            return Err(RootRecoveryError::InvalidSuccessorCommitment);
        }
        let successor_pubkey = successor_keypair.public_key_bytes();
        if new_manifest.root_pubkey != successor_pubkey || new_manifest.pq_pubkey.is_some() {
            return Err(RootRecoveryError::SuccessorPubkeyMismatch);
        }
        let next_successor_commitment = new_manifest.successor_commitment;
        let (cid, body_cbor) = Self::signing_material(
            prev_epoch,
            prev_manifest_cid,
            successor_pubkey,
            next_successor_commitment,
            &new_manifest,
            None,
        )?;
        let sig_by_successor =
            successor_keypair.sign_bytes(DOMAIN_ROOT_SUCCESSOR_ROTATION, &cid, &body_cbor);
        Ok(Self {
            prev_epoch,
            prev_manifest_cid,
            successor_pubkey,
            next_successor_commitment,
            new_manifest,
            sig_by_successor,
            sig_by_prev_root: None,
            pq_pubkey: None,
            pq_sig_by_successor: None,
            pq_sig_by_prev_root: None,
        })
    }

    /// Sign an instant pre-committed successor rotation with a crypto-agile `successor_keypair`
    /// (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`), supporting Ed25519 -> PQ/hybrid transitions.
    pub fn sign_agile(
        successor_keypair: &AgileKeypair,
        prev_epoch: u64,
        prev_manifest_cid: Cid,
        new_manifest: RootTrustManifest,
    ) -> Result<Self, RootRecoveryError> {
        if new_manifest.successor_commitment.0 == [0u8; 32] {
            return Err(RootRecoveryError::InvalidSuccessorCommitment);
        }
        let revealed_pk = successor_keypair.public_key();
        let manifest_pk = new_manifest.root_public_key()?;
        if revealed_pk != manifest_pk {
            return Err(RootRecoveryError::SuccessorPubkeyMismatch);
        }
        let (successor_pubkey, pq_pubkey) = split_agile_pubkey(revealed_pk);
        let next_successor_commitment = new_manifest.successor_commitment;
        let (cid, body_cbor) = Self::signing_material(
            prev_epoch,
            prev_manifest_cid,
            successor_pubkey,
            next_successor_commitment,
            &new_manifest,
            pq_pubkey.as_ref(),
        )?;
        let sig_mat =
            successor_keypair.sign_bytes(DOMAIN_ROOT_SUCCESSOR_ROTATION, &cid, &body_cbor)?;
        let (sig_by_successor, pq_sig_by_successor) = split_agile_signature(sig_mat);
        Ok(Self {
            prev_epoch,
            prev_manifest_cid,
            successor_pubkey,
            next_successor_commitment,
            new_manifest,
            sig_by_successor,
            sig_by_prev_root: None,
            pq_pubkey,
            pq_sig_by_successor,
            pq_sig_by_prev_root: None,
        })
    }

    /// Attach an optional classic Ed25519 retiring-root counter-signature for planned cooperative rotations.
    pub fn with_prev_root_countersig(
        mut self,
        prev_root_keypair: &DaemonKeypair,
    ) -> Result<Self, RootRecoveryError> {
        let (cid, body_cbor) = Self::signing_material(
            self.prev_epoch,
            self.prev_manifest_cid,
            self.successor_pubkey,
            self.next_successor_commitment,
            &self.new_manifest,
            self.pq_pubkey.as_ref(),
        )?;
        let sig = prev_root_keypair.sign_bytes(DOMAIN_ROOT_SUCCESSOR_ROTATION, &cid, &body_cbor);
        self.sig_by_prev_root = Some(sig);
        self.pq_sig_by_prev_root = None;
        Ok(self)
    }

    /// Attach an optional crypto-agile retiring-root counter-signature for planned cooperative rotations.
    pub fn with_prev_root_countersig_agile(
        mut self,
        prev_root_keypair: &AgileKeypair,
    ) -> Result<Self, RootRecoveryError> {
        let (cid, body_cbor) = Self::signing_material(
            self.prev_epoch,
            self.prev_manifest_cid,
            self.successor_pubkey,
            self.next_successor_commitment,
            &self.new_manifest,
            self.pq_pubkey.as_ref(),
        )?;
        let sig_mat =
            prev_root_keypair.sign_bytes(DOMAIN_ROOT_SUCCESSOR_ROTATION, &cid, &body_cbor)?;
        let (sig64, pq_sig) = split_agile_signature(sig_mat);
        self.sig_by_prev_root = if pq_sig.is_none() { Some(sig64) } else { None };
        self.pq_sig_by_prev_root = pq_sig;
        Ok(self)
    }

    /// Verify this successor rotation against `prev_manifest` without mutating state.
    pub fn verify_against(
        &self,
        prev_manifest: &VerifiedTrustManifest,
    ) -> Result<VerifiedTrustManifest, RootRecoveryError> {
        if self.prev_epoch != prev_manifest.root_epoch() {
            return Err(RootRecoveryError::InvalidTargetEpoch {
                expected_epoch: prev_manifest.root_epoch().saturating_add(1),
                provided_epoch: self.new_manifest.root_epoch,
            });
        }
        if self.prev_manifest_cid != prev_manifest.manifest_cid() {
            return Err(RootRecoveryError::PrevManifestCidMismatch);
        }
        let expected_epoch = prev_manifest.root_epoch().saturating_add(1);
        if self.new_manifest.root_epoch != expected_epoch {
            return Err(RootRecoveryError::InvalidTargetEpoch {
                expected_epoch,
                provided_epoch: self.new_manifest.root_epoch,
            });
        }
        if self.new_manifest.prev_manifest_cid != Some(prev_manifest.manifest_cid()) {
            return Err(RootRecoveryError::PrevManifestCidMismatch);
        }
        if self.new_manifest.root_did_bytes != prev_manifest.root_did_bytes() {
            return Err(RootRecoveryError::MeshTopicMismatch);
        }
        if self.next_successor_commitment.0 == [0u8; 32]
            || self.next_successor_commitment != self.new_manifest.successor_commitment
        {
            return Err(RootRecoveryError::InvalidSuccessorCommitment);
        }

        let revealed_pk = reconstruct_agile_pubkey(
            self.new_manifest.root_did,
            self.successor_pubkey,
            self.pq_pubkey.as_ref(),
        )
        .map_err(|e| RootRecoveryError::InvalidPublicKey(e.to_string()))?;
        let manifest_pk = self.new_manifest.root_public_key()?;
        if revealed_pk != manifest_pk {
            return Err(RootRecoveryError::SuccessorPubkeyMismatch);
        }
        if !verify_successor_commitment_agile(&prev_manifest.successor_commitment(), &revealed_pk) {
            return Err(RootRecoveryError::SuccessorCommitmentMismatch);
        }

        let verified_new = self.new_manifest.verify()?;

        let (cid, body_cbor) = Self::signing_material(
            self.prev_epoch,
            self.prev_manifest_cid,
            self.successor_pubkey,
            self.next_successor_commitment,
            &self.new_manifest,
            self.pq_pubkey.as_ref(),
        )?;
        let succ_sig = self
            .pq_sig_by_successor
            .clone()
            .unwrap_or(SignatureMaterial::Ed25519(self.sig_by_successor));
        verify_agile(
            &revealed_pk,
            verified_new.root_did(),
            DOMAIN_ROOT_SUCCESSOR_ROTATION,
            &cid,
            &body_cbor,
            &succ_sig,
        )?;

        let prev_sig_opt = self
            .pq_sig_by_prev_root
            .clone()
            .or_else(|| self.sig_by_prev_root.map(SignatureMaterial::Ed25519));
        if let Some(prev_sig) = prev_sig_opt {
            verify_agile(
                prev_manifest.root_public_key(),
                prev_manifest.root_did(),
                DOMAIN_ROOT_SUCCESSOR_ROTATION,
                &cid,
                &body_cbor,
                &prev_sig,
            )?;
        }

        Ok(verified_new)
    }
}

/// Guardian-quorum owner-root recovery proposal enforcing mixed `Human` + `Device`
/// guardian quorum and checkpoint-epoch challenge delay (`recovery_delay_epochs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianRecoveryProposal {
    pub prev_epoch: u64,
    pub prev_manifest_cid: Cid,
    pub new_manifest: RootTrustManifest,
    pub approvals: Vec<SignedGuardianApproval>,
    pub initiated_at_checkpoint_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<PublicKeyMaterial>,
}

impl GuardianRecoveryProposal {
    /// Verify `self` against `prev_manifest` and `(revoked_dids, equivocators)`, enforcing
    /// mandatory non-zero successor commitment, `>= guardian_threshold` distinct verified
    /// guardians (classic Ed25519 or PQ/hybrid), AND mixed `Human` + `Device` guardian classes.
    pub fn verify_against(
        &self,
        prev_manifest: &VerifiedTrustManifest,
        revoked_dids: &[Did],
        equivocators: &[Did],
    ) -> Result<(VerifiedTrustManifest, BTreeSet<Did>), RootRecoveryError> {
        if prev_manifest.guardian_threshold() == 0 || prev_manifest.guardians().is_empty() {
            return Err(RootRecoveryError::NoGuardiansConfigured);
        }
        if self.prev_epoch != prev_manifest.root_epoch()
            || self.prev_manifest_cid != prev_manifest.manifest_cid()
        {
            return Err(RootRecoveryError::PrevManifestCidMismatch);
        }
        let expected_epoch = prev_manifest.root_epoch().saturating_add(1);
        if self.new_manifest.root_epoch != expected_epoch {
            return Err(RootRecoveryError::InvalidTargetEpoch {
                expected_epoch,
                provided_epoch: self.new_manifest.root_epoch,
            });
        }
        if self.new_manifest.prev_manifest_cid != Some(prev_manifest.manifest_cid()) {
            return Err(RootRecoveryError::PrevManifestCidMismatch);
        }
        if self.new_manifest.root_did_bytes != prev_manifest.root_did_bytes() {
            return Err(RootRecoveryError::MeshTopicMismatch);
        }

        let verified_new = self.new_manifest.verify()?;
        if let Some(ref pq_pk) = self.pq_pubkey
            && pq_pk != verified_new.root_public_key()
        {
            return Err(RootRecoveryError::SuccessorPubkeyMismatch);
        }
        let target_cid = verified_new.manifest_cid();

        let mut verified_guardians = BTreeSet::new();
        let mut has_human = false;
        let mut has_device = false;

        for approval in &self.approvals {
            let g_did = approval.body.guardian;
            if approval.body.target_epoch != verified_new.root_epoch()
                || approval.body.target_manifest_cid != target_cid
            {
                continue;
            }
            if revoked_dids.contains(&g_did) || equivocators.contains(&g_did) {
                continue;
            }
            let Some(g_pk) = prev_manifest.guardian_public_key(g_did) else {
                continue;
            };
            let Some(g_class) = prev_manifest.guardian_class(g_did) else {
                continue;
            };
            if approval.verify_agile(g_pk).is_ok() && verified_guardians.insert(g_did) {
                match g_class {
                    GuardianClass::Human => has_human = true,
                    GuardianClass::Device => has_device = true,
                }
            }
        }

        let verified_count = verified_guardians.len() as u64;
        if verified_count < prev_manifest.guardian_threshold() {
            return Err(RootRecoveryError::InsufficientGuardianQuorum {
                verified: verified_count,
                required: prev_manifest.guardian_threshold(),
            });
        }
        if !has_human || !has_device {
            return Err(RootRecoveryError::HomogeneousGuardianQuorum {
                has_human,
                has_device,
            });
        }

        Ok((verified_new, verified_guardians))
    }
}

/// Active pending guardian recovery awaiting checkpoint-epoch delay completion.
#[derive(Debug, Clone)]
pub struct PendingGuardianRecovery {
    pub proposal: GuardianRecoveryProposal,
    pub verified_manifest: VerifiedTrustManifest,
    pub verified_guardians: BTreeSet<Did>,
    pub start_epoch: u64,
    pub delay_epochs: u64,
    pub target_manifest_cid: Cid,
}

/// Authenticated single-step owner-root transition carried during split-brain partition healing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transition", rename_all = "camelCase")]
pub enum RootTransitionBundle {
    /// Instant pre-committed successor reveal transition.
    Successor(RootSuccessorRotation),
    /// Completed unvetoed guardian-quorum recovery transition.
    GuardianRecovery {
        proposal: GuardianRecoveryProposal,
        completed_at_checkpoint_epoch: u64,
    },
}

impl RootTransitionBundle {
    #[must_use]
    pub const fn target_epoch(&self) -> u64 {
        match self {
            Self::Successor(rot) => rot.new_manifest.root_epoch,
            Self::GuardianRecovery { proposal, .. } => proposal.new_manifest.root_epoch,
        }
    }
}

/// Deterministic outcome of applying an owner-root rotation, recovery, manifest, or partition heal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootTransitionOutcome {
    /// Instant pre-committed successor rotation activated (`0` delay).
    SuccessorRotated {
        new_epoch: u64,
        new_root_did: Did,
        manifest_cid: Cid,
        dropped_dids: Vec<Did>,
        evicted_cache_entries: usize,
    },
    /// Mixed-class guardian recovery accepted into checkpoint challenge window.
    GuardianRecoveryPending {
        target_epoch: u64,
        target_manifest_cid: Cid,
        start_epoch: u64,
        ready_at_epoch: u64,
        verified_guardians: usize,
    },
    /// Unvetoed guardian recovery activated after `recovery_delay_epochs` checkpoints elapsed.
    GuardianRecoveryActivated {
        new_epoch: u64,
        new_root_did: Did,
        manifest_cid: Cid,
        dropped_dids: Vec<Did>,
        evicted_cache_entries: usize,
    },
    /// Split-brain partition healed automatically to a higher verified `root_epoch`.
    PartitionHealed {
        from_epoch: u64,
        to_epoch: u64,
        manifest_cid: Cid,
    },
    /// Conflicting valid manifest detected at the same `root_epoch`; `root_equivocated = true`.
    EquivocationDetected { evidence: RootFaultEvidence },
    /// Exact `(epoch, manifest_cid)` was already known and active (idempotent replay).
    Duplicate { epoch: u64, manifest_cid: Cid },
}

/// Synchronized owner-root trust ledger tracking the active manifest, historical root keys
/// (for `Tier::Low`/`Medium` grandfathering vs `Tier::High` stale-root rejection), pending
/// guardian recovery, burned recovery CIDs, and recorded `RootFaultEvidence`.
#[derive(Debug, Clone)]
pub struct RootTrustLedger {
    active_manifest: VerifiedTrustManifest,
    active_root_alg: SigAlg,
    manifests_by_epoch: BTreeMap<u64, VerifiedTrustManifest>,
    historical_roots: BTreeMap<u64, (Did, VerifyingKey)>,
    historical_root_pks: BTreeMap<u64, (Did, PublicKeyMaterial)>,
    pending_recovery: Option<PendingGuardianRecovery>,
    burned_recovery_cids: BTreeSet<Cid>,
    root_fault_evidence: Vec<RootFaultEvidence>,
}

impl RootTrustLedger {
    /// Bootstrap a `RootTrustLedger` from the node's initial verified `VerifiedTrustManifest`.
    #[must_use]
    pub fn new(initial_manifest: VerifiedTrustManifest) -> Self {
        let mut manifests_by_epoch = BTreeMap::new();
        let mut historical_roots = BTreeMap::new();
        let mut historical_root_pks = BTreeMap::new();
        let epoch = initial_manifest.root_epoch();
        let active_root_alg = initial_manifest.root_sig_alg();
        if let Some(vk) = initial_manifest.root_verifying_key() {
            historical_roots.insert(epoch, (initial_manifest.root_did(), vk));
        }
        historical_root_pks.insert(
            epoch,
            (
                initial_manifest.root_did(),
                initial_manifest.root_public_key().clone(),
            ),
        );
        manifests_by_epoch.insert(epoch, initial_manifest.clone());
        Self {
            active_manifest: initial_manifest,
            active_root_alg,
            manifests_by_epoch,
            historical_roots,
            historical_root_pks,
            pending_recovery: None,
            burned_recovery_cids: BTreeSet::new(),
            root_fault_evidence: Vec::new(),
        }
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &VerifiedTrustManifest {
        &self.active_manifest
    }

    #[must_use]
    pub const fn active_epoch(&self) -> u64 {
        self.active_manifest.root_epoch()
    }

    /// Return the active owner-root's signature algorithm (`Ed25519`, `MlDsa44`, or `HybridEd25519MlDsa44`).
    #[must_use]
    pub const fn active_root_alg(&self) -> SigAlg {
        self.active_root_alg
    }

    #[must_use]
    pub const fn historical_roots(&self) -> &BTreeMap<u64, (Did, VerifyingKey)> {
        &self.historical_roots
    }

    /// Return historical crypto-agile owner-root public keys indexed by root epoch.
    #[must_use]
    pub const fn historical_root_pks(&self) -> &BTreeMap<u64, (Did, PublicKeyMaterial)> {
        &self.historical_root_pks
    }

    #[must_use]
    pub fn manifest_at_epoch(&self, epoch: u64) -> Option<&VerifiedTrustManifest> {
        self.manifests_by_epoch.get(&epoch)
    }

    #[must_use]
    pub const fn pending_recovery(&self) -> Option<&PendingGuardianRecovery> {
        self.pending_recovery.as_ref()
    }

    #[must_use]
    pub fn root_fault_evidence(&self) -> &[RootFaultEvidence] {
        &self.root_fault_evidence
    }

    pub fn record_fault_evidence(&mut self, evidence: RootFaultEvidence) {
        if !self.root_fault_evidence.contains(&evidence) {
            self.root_fault_evidence.push(evidence);
        }
    }

    /// Snapshot the historical classic Ed25519 root key map for lock-free bundle evaluation.
    #[must_use]
    pub fn historical_roots_snapshot(&self) -> BTreeMap<u64, (Did, VerifyingKey)> {
        self.historical_roots.clone()
    }

    /// Snapshot the historical crypto-agile root key map for lock-free bundle evaluation.
    #[must_use]
    pub fn historical_root_pks_snapshot(&self) -> BTreeMap<u64, (Did, PublicKeyMaterial)> {
        self.historical_root_pks.clone()
    }
}

/// Synchronize `NodeState` owner-root fields from an initial `VerifiedTrustManifest`.
pub fn sync_state_from_manifest(state: &mut NodeState, manifest: &VerifiedTrustManifest) {
    state.trusted_witnesses = manifest.trusted_witnesses().to_vec();
    state.trusted_authenticators = manifest.trusted_authenticators().to_vec();
    state.active_root_epoch = manifest.root_epoch();
    state.active_manifest_hash = Hash::from(manifest.manifest_cid());
    state.active_successor_commitment = Hash::from(manifest.successor_commitment());
    state.recovery_delay_epochs = manifest.recovery_delay_epochs();
    state.veto_cooldown_epochs = manifest.veto_cooldown_epochs();
    let sym = manifest.to_symbolic_root_manifest();
    if !state
        .known_root_manifests
        .iter()
        .any(|m| m.epoch == sym.epoch && m.manifest_hash == sym.manifest_hash)
    {
        state.known_root_manifests.push(sym);
    }
}

/// Atomically install a verified rotated manifest across `state`, `registry`, `rotation_ledger`,
/// `root_ledger`, `gossip_key_ring`, and `cache`.
///
/// Any device omitted from `new_manifest` is immediately dropped from `KeyRegistry`,
/// `trusted_witnesses`, `trusted_authenticators`, and `KeyRotationLedger`, and stale
/// `CidCache` artifacts referencing dropped or retired keys are evicted.
fn activate_verified_manifest(
    state: &mut NodeState,
    registry: &mut KeyRegistry,
    rotation_ledger: &mut KeyRotationLedger,
    root_ledger: &mut RootTrustLedger,
    gossip_key_ring: &mut GossipKeyRing,
    cache: &mut CidCache,
    new_manifest: VerifiedTrustManifest,
) -> (Vec<Did>, usize) {
    let prev_manifest = root_ledger.active_manifest.clone();
    let new_dids = new_manifest.enrolled_dids();

    // Identify omitted devices so we can drop them and evict their cached public keys.
    let mut dropped_dids = Vec::new();
    let mut evicted_cache = 0usize;
    if prev_manifest.root_public_key() != new_manifest.root_public_key() {
        evicted_cache += cache.evict_referencing_agile_pubkey(prev_manifest.root_public_key());
    }
    for old_rec in prev_manifest.enrollments() {
        if !new_dids.contains(&old_rec.did) {
            dropped_dids.push(old_rec.did);
            if let Ok(old_pk) = old_rec.device_public_key() {
                evicted_cache += cache.evict_referencing_agile_pubkey(&old_pk);
            } else {
                evicted_cache += cache.evict_referencing_pubkey(&old_rec.pubkey);
            }
        }
    }
    dropped_dids.sort_unstable();
    dropped_dids.dedup();

    // Replace KeyRegistry strictly from the newly verified manifest (immediate carry-forward drop).
    *registry = new_manifest.build_key_registry();

    // Update KeyRotationLedger root authority and prune dropped devices.
    rotation_ledger.set_root_did(Some(new_manifest.root_did()));
    rotation_ledger.retain_dids(&new_dids);

    // Rotate symmetric mesh_gossip_key with refreshed per-sender peer chains while retaining
    // previous static sub-root in the bounded overlap ring (when in StaticCompat mode).
    let mut all_peers = new_dids.clone();
    all_peers.insert(new_manifest.root_did());
    for g in new_manifest.guardians() {
        all_peers.insert(g.did);
    }
    gossip_key_ring.rotate_epoch(
        new_manifest.root_epoch(),
        *new_manifest.mesh_gossip_key(),
        state.current_checkpoint_epoch,
        Some(&all_peers),
    );

    // Synchronize NodeState root epoch, carry-forward witness/authenticator sets, and clear pending recovery.
    state.recovery_pending = false;
    state.recovery_start_epoch = 0;
    sync_state_from_manifest(state, &new_manifest);

    // Record in RootTrustLedger.
    let epoch = new_manifest.root_epoch();
    if let Some(vk) = new_manifest.root_verifying_key() {
        root_ledger
            .historical_roots
            .insert(epoch, (new_manifest.root_did(), vk));
    }
    root_ledger.historical_root_pks.insert(
        epoch,
        (
            new_manifest.root_did(),
            new_manifest.root_public_key().clone(),
        ),
    );
    root_ledger
        .manifests_by_epoch
        .insert(epoch, new_manifest.clone());
    root_ledger.pending_recovery = None;
    root_ledger.active_root_alg = new_manifest.root_sig_alg();
    root_ledger.active_manifest = new_manifest;

    (dropped_dids, evicted_cache)
}

/// Verify and instantly activate a pre-committed `RootSuccessorRotation` (`0` delay).
///
/// Lock order: `state` -> `registry` -> `rotation_ledger` -> `root_ledger` -> `gossip_key_ring` -> `cache`.
#[allow(clippy::too_many_arguments)]
pub fn apply_successor_rotation(
    state_lock: &RwLock<NodeState>,
    registry_lock: &RwLock<KeyRegistry>,
    rotation_ledger_lock: &RwLock<KeyRotationLedger>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    gossip_key_ring_lock: &RwLock<GossipKeyRing>,
    cache_lock: &RwLock<CidCache>,
    rotation: &RootSuccessorRotation,
) -> Result<RootTransitionOutcome, RootRecoveryError> {
    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut registry = registry_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut rotation_ledger = rotation_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut gossip_key_ring = gossip_key_ring_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut cache = cache_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    let active_epoch = root_ledger.active_epoch();
    let target_epoch = rotation.new_manifest.root_epoch;

    // Detect duplicate or conflicting same-epoch successor rotation (equivocation).
    if let Some(existing_at_target) = root_ledger.manifests_by_epoch.get(&target_epoch).cloned() {
        let prev_epoch = target_epoch.saturating_sub(1);
        if let Some(prev_manifest) = root_ledger.manifests_by_epoch.get(&prev_epoch).cloned() {
            let verified_cand = rotation.verify_against(&prev_manifest)?;
            if verified_cand.manifest_cid() == existing_at_target.manifest_cid() {
                return Ok(RootTransitionOutcome::Duplicate {
                    epoch: target_epoch,
                    manifest_cid: existing_at_target.manifest_cid(),
                });
            }
            // Two distinct validly signed successor manifests at the same epoch -> root equivocation!
            state.root_equivocated = true;
            let evidence = RootFaultEvidence {
                epoch: target_epoch,
                manifest_hash1: Hash::from(existing_at_target.manifest_cid()),
                manifest_hash2: Hash::from(verified_cand.manifest_cid()),
                root_did: verified_cand.root_did(),
            };
            root_ledger.record_fault_evidence(evidence);
            return Ok(RootTransitionOutcome::EquivocationDetected { evidence });
        }
    }

    if target_epoch < active_epoch {
        return Err(RootRecoveryError::EpochRollback {
            active_epoch,
            provided_epoch: target_epoch,
        });
    }
    if state.root_equivocated {
        return Err(RootRecoveryError::RootEquivocated);
    }

    let verified_new = rotation.verify_against(&root_ledger.active_manifest)?;
    let new_epoch = verified_new.root_epoch();
    let new_root_did = verified_new.root_did();
    let manifest_cid = verified_new.manifest_cid();

    let (dropped_dids, evicted_cache_entries) = activate_verified_manifest(
        &mut state,
        &mut registry,
        &mut rotation_ledger,
        &mut root_ledger,
        &mut gossip_key_ring,
        &mut cache,
        verified_new,
    );

    Ok(RootTransitionOutcome::SuccessorRotated {
        new_epoch,
        new_root_did,
        manifest_cid,
        dropped_dids,
        evicted_cache_entries,
    })
}

/// Submit a mixed `Human` + `Device` guardian-quorum recovery proposal into the checkpoint-epoch
/// challenge window (`recovery_delay_epochs`).
///
/// Lock order: `state` -> `root_ledger`.
pub fn propose_guardian_recovery(
    state_lock: &RwLock<NodeState>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    proposal: &GuardianRecoveryProposal,
) -> Result<RootTransitionOutcome, RootRecoveryError> {
    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    if state.root_equivocated {
        return Err(RootRecoveryError::RootEquivocated);
    }
    if state.recovery_pending || root_ledger.pending_recovery.is_some() {
        return Err(RootRecoveryError::RecoveryAlreadyPending);
    }
    if proposal.initiated_at_checkpoint_epoch > state.current_checkpoint_epoch {
        return Err(RootRecoveryError::FutureCheckpointEpoch {
            provided: proposal.initiated_at_checkpoint_epoch,
            current: state.current_checkpoint_epoch,
        });
    }

    let active_epoch = root_ledger.active_epoch();
    if proposal.new_manifest.root_epoch < active_epoch {
        return Err(RootRecoveryError::EpochRollback {
            active_epoch,
            provided_epoch: proposal.new_manifest.root_epoch,
        });
    }

    // Enforce veto cooldown strictly via checkpoint epochs (zero wall clock).
    if let Some(last_veto) = state.last_veto_epoch {
        let cooldown = root_ledger.active_manifest.veto_cooldown_epochs();
        let elapsed_initiated = proposal
            .initiated_at_checkpoint_epoch
            .saturating_sub(last_veto);
        let elapsed_current = state.current_checkpoint_epoch.saturating_sub(last_veto);
        if elapsed_initiated < cooldown || elapsed_current < cooldown {
            return Err(RootRecoveryError::VetoCooldownActive {
                last_veto_epoch: last_veto,
                cooldown_epochs: cooldown,
                current_epoch: state.current_checkpoint_epoch,
            });
        }
    }

    let (verified_new, verified_guardians) = proposal.verify_against(
        &root_ledger.active_manifest,
        &state.revoked_dids,
        &state.equivocators,
    )?;

    let target_manifest_cid = verified_new.manifest_cid();
    if root_ledger
        .burned_recovery_cids
        .contains(&target_manifest_cid)
    {
        return Err(RootRecoveryError::RecoveryAttemptBurned {
            manifest_cid: target_manifest_cid,
        });
    }

    let delay_epochs = root_ledger.active_manifest.recovery_delay_epochs();
    let start_epoch = proposal.initiated_at_checkpoint_epoch;
    let ready_at_epoch = start_epoch.saturating_add(delay_epochs);
    let target_epoch = verified_new.root_epoch();
    let guardian_count = verified_guardians.len();

    state.recovery_pending = true;
    state.recovery_start_epoch = start_epoch;
    state.recovery_delay_epochs = delay_epochs;

    root_ledger.pending_recovery = Some(PendingGuardianRecovery {
        proposal: proposal.clone(),
        verified_manifest: verified_new,
        verified_guardians,
        start_epoch,
        delay_epochs,
        target_manifest_cid,
    });

    Ok(RootTransitionOutcome::GuardianRecoveryPending {
        target_epoch,
        target_manifest_cid,
        start_epoch,
        ready_at_epoch,
        verified_guardians: guardian_count,
    })
}

/// Finalize and activate a pending unvetoed guardian recovery once
/// `current_checkpoint_epoch >= start_epoch + recovery_delay_epochs`.
///
/// Lock order: `state` -> `registry` -> `rotation_ledger` -> `root_ledger` -> `gossip_key_ring` -> `cache`.
pub fn finalize_guardian_recovery(
    state_lock: &RwLock<NodeState>,
    registry_lock: &RwLock<KeyRegistry>,
    rotation_ledger_lock: &RwLock<KeyRotationLedger>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    gossip_key_ring_lock: &RwLock<GossipKeyRing>,
    cache_lock: &RwLock<CidCache>,
) -> Result<RootTransitionOutcome, RootRecoveryError> {
    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut registry = registry_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut rotation_ledger = rotation_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut gossip_key_ring = gossip_key_ring_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut cache = cache_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    if state.root_equivocated {
        return Err(RootRecoveryError::RootEquivocated);
    }
    let Some(pending) = root_ledger.pending_recovery.clone() else {
        return Err(RootRecoveryError::NoPendingRecovery);
    };
    if !state.recovery_pending {
        return Err(RootRecoveryError::NoPendingRecovery);
    }

    let elapsed = state
        .current_checkpoint_epoch
        .saturating_sub(pending.start_epoch);
    if elapsed < pending.delay_epochs {
        return Err(RootRecoveryError::RecoveryDelayNotElapsed {
            current_epoch: state.current_checkpoint_epoch,
            ready_at_epoch: pending.start_epoch.saturating_add(pending.delay_epochs),
        });
    }

    // Re-verify guardian quorum against any revocations/equivocations that arrived during delay.
    let (verified_new, _) = pending.proposal.verify_against(
        &root_ledger.active_manifest,
        &state.revoked_dids,
        &state.equivocators,
    )?;

    let new_epoch = verified_new.root_epoch();
    let new_root_did = verified_new.root_did();
    let manifest_cid = verified_new.manifest_cid();

    let (dropped_dids, evicted_cache_entries) = activate_verified_manifest(
        &mut state,
        &mut registry,
        &mut rotation_ledger,
        &mut root_ledger,
        &mut gossip_key_ring,
        &mut cache,
        verified_new,
    );

    Ok(RootTransitionOutcome::GuardianRecoveryActivated {
        new_epoch,
        new_root_did,
        manifest_cid,
        dropped_dids,
        evicted_cache_entries,
    })
}

/// Apply an active-root-signed `SignedRecoveryVeto` during the challenge window:
/// burns the pending recovery attempt, sets `last_veto_epoch` enforcing `veto_cooldown_epochs`,
/// and emits canonical `sim_core::RootFaultEvidence`.
///
/// Lock order: `state` -> `root_ledger`.
pub fn apply_recovery_veto(
    state_lock: &RwLock<NodeState>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    veto: &SignedRecoveryVeto,
) -> Result<RootFaultEvidence, RootRecoveryError> {
    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    let Some(pending) = root_ledger.pending_recovery.clone() else {
        return Err(RootRecoveryError::NoPendingRecovery);
    };
    if !state.recovery_pending {
        return Err(RootRecoveryError::NoPendingRecovery);
    }

    let (active_root_did, active_root_epoch, active_manifest_hash, active_root_pk) = {
        let active = &root_ledger.active_manifest;
        (
            active.root_did(),
            active.root_epoch(),
            Hash::from(active.manifest_cid()),
            active.root_public_key().clone(),
        )
    };
    if veto.body.root_did != active_root_did
        || veto.body.epoch != active_root_epoch
        || veto.body.target_manifest_cid != pending.target_manifest_cid
    {
        return Err(RootRecoveryError::InvalidVetoTarget);
    }

    // Veto MUST occur strictly inside the challenge window (`elapsed < delay_epochs`).
    let ready_at = pending.start_epoch.saturating_add(pending.delay_epochs);
    if state.current_checkpoint_epoch >= ready_at
        || veto.body.veto_checkpoint_epoch >= ready_at
        || veto.body.veto_checkpoint_epoch < pending.start_epoch
    {
        return Err(RootRecoveryError::ChallengeWindowElapsed);
    }

    veto.verify_agile(&active_root_pk)?;

    let effective_veto_epoch = veto
        .body
        .veto_checkpoint_epoch
        .max(state.current_checkpoint_epoch);

    // Burn the pending recovery attempt and record cooldown anchor.
    root_ledger.pending_recovery = None;
    root_ledger
        .burned_recovery_cids
        .insert(pending.target_manifest_cid);
    state.recovery_pending = false;
    state.recovery_start_epoch = 0;
    state.current_checkpoint_epoch = effective_veto_epoch;
    state.last_veto_epoch = Some(effective_veto_epoch);

    let evidence = RootFaultEvidence {
        epoch: active_root_epoch,
        manifest_hash1: active_manifest_hash,
        manifest_hash2: Hash::from(pending.target_manifest_cid),
        root_did: active_root_did,
    };
    root_ledger.record_fault_evidence(evidence);

    Ok(evidence)
}

/// Ingest a raw `RootTrustManifest` for same-epoch equivocation detection and rollback rejection.
///
/// - Two distinct valid manifests at the same `root_epoch` from a recognized root authority
///   deterministically set `root_equivocated = true` and emit `RootFaultEvidence` (never auto-resolved).
/// - Rollback (`candidate.root_epoch < active_epoch`) is rejected fail-closed (`EpochRollback`).
/// - Higher-epoch transitions require `apply_successor_rotation`, `propose_guardian_recovery`,
///   or `heal_partition_with_transitions`.
///
/// Lock order: `state` -> `root_ledger`.
pub fn ingest_root_manifest(
    state_lock: &RwLock<NodeState>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    candidate: &RootTrustManifest,
) -> Result<RootTransitionOutcome, RootRecoveryError> {
    let verified = candidate.verify()?;

    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    if verified.root_did_bytes() != root_ledger.active_manifest.root_did_bytes() {
        return Err(RootRecoveryError::MeshTopicMismatch);
    }

    let cand_epoch = verified.root_epoch();
    let active_epoch = root_ledger.active_epoch();

    // Check equal-epoch conflict against any known manifest at `cand_epoch`.
    if let Some(existing) = root_ledger.manifests_by_epoch.get(&cand_epoch).cloned() {
        if existing.manifest_cid() == verified.manifest_cid() {
            return Ok(RootTransitionOutcome::Duplicate {
                epoch: cand_epoch,
                manifest_cid: existing.manifest_cid(),
            });
        }

        // Confirm `candidate` originates from the same root key or a successor key
        // cryptographically pre-committed by the stored parent manifest so unrelated
        // external keypairs cannot trigger false equivocation.
        let same_root_key = verified.root_public_key() == existing.root_public_key();
        let parent_committed_successor = cand_epoch > 0
            && root_ledger
                .manifests_by_epoch
                .get(&(cand_epoch - 1))
                .is_some_and(|parent| {
                    verified.prev_manifest_cid() == Some(parent.manifest_cid())
                        && verify_successor_commitment_agile(
                            &parent.successor_commitment(),
                            verified.root_public_key(),
                        )
                });
        if !same_root_key && !parent_committed_successor {
            return Err(RootRecoveryError::UntrustedRootManifest);
        }

        state.root_equivocated = true;
        let evidence = RootFaultEvidence {
            epoch: cand_epoch,
            manifest_hash1: Hash::from(existing.manifest_cid()),
            manifest_hash2: Hash::from(verified.manifest_cid()),
            root_did: verified.root_did(),
        };
        root_ledger.record_fault_evidence(evidence);
        return Ok(RootTransitionOutcome::EquivocationDetected { evidence });
    }

    if cand_epoch < active_epoch {
        return Err(RootRecoveryError::EpochRollback {
            active_epoch,
            provided_epoch: cand_epoch,
        });
    }

    Err(RootRecoveryError::UnauthenticatedRootTransition)
}

/// Automatically heal a split-brain partition by verifying and applying an ordered chain of
/// authenticated owner-root transitions to a higher verified `root_epoch`.
///
/// - Rollback (`max_epoch < active_epoch`) is strictly rejected fail-closed (`EpochRollback`).
/// - Equal-epoch conflicts set `root_equivocated = true` and NEVER auto-resolve.
/// - Every step `E -> E+1` must verify cryptographically via pre-committed successor reveal or
///   mixed Human+Device guardian quorum with elapsed `recovery_delay_epochs`.
///
/// Lock order: `state` -> `registry` -> `rotation_ledger` -> `root_ledger` -> `gossip_key_ring` -> `cache`.
pub fn heal_partition_with_transitions(
    state_lock: &RwLock<NodeState>,
    registry_lock: &RwLock<KeyRegistry>,
    rotation_ledger_lock: &RwLock<KeyRotationLedger>,
    root_ledger_lock: &RwLock<RootTrustLedger>,
    gossip_key_ring_lock: &RwLock<GossipKeyRing>,
    cache_lock: &RwLock<CidCache>,
    transitions: &[RootTransitionBundle],
) -> Result<RootTransitionOutcome, RootRecoveryError> {
    if transitions.is_empty() {
        return Err(RootRecoveryError::UnauthenticatedRootTransition);
    }

    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut registry = registry_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut rotation_ledger = rotation_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut root_ledger = root_ledger_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut gossip_key_ring = gossip_key_ring_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut cache = cache_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    if state.root_equivocated {
        return Err(RootRecoveryError::RootEquivocated);
    }

    let start_epoch = root_ledger.active_epoch();
    let max_provided_epoch = transitions
        .iter()
        .map(RootTransitionBundle::target_epoch)
        .max()
        .unwrap_or(0);
    if max_provided_epoch < start_epoch {
        return Err(RootRecoveryError::EpochRollback {
            active_epoch: start_epoch,
            provided_epoch: max_provided_epoch,
        });
    }

    let mut applied_any = false;
    for tr in transitions {
        let target_epoch = tr.target_epoch();

        // If we already hold a manifest at `target_epoch`, verify whether this transition is
        // an idempotent duplicate or a same-epoch equivocation!
        if let Some(existing) = root_ledger.manifests_by_epoch.get(&target_epoch).cloned() {
            let prev_epoch = target_epoch.saturating_sub(1);
            if let Some(prev_manifest) = root_ledger.manifests_by_epoch.get(&prev_epoch).cloned() {
                let verified_cand = match tr {
                    RootTransitionBundle::Successor(rot) => rot.verify_against(&prev_manifest)?,
                    RootTransitionBundle::GuardianRecovery {
                        proposal,
                        completed_at_checkpoint_epoch,
                    } => {
                        let elapsed = completed_at_checkpoint_epoch
                            .saturating_sub(proposal.initiated_at_checkpoint_epoch);
                        if elapsed < prev_manifest.recovery_delay_epochs() {
                            return Err(RootRecoveryError::RecoveryDelayNotElapsed {
                                current_epoch: *completed_at_checkpoint_epoch,
                                ready_at_epoch: proposal
                                    .initiated_at_checkpoint_epoch
                                    .saturating_add(prev_manifest.recovery_delay_epochs()),
                            });
                        }
                        proposal
                            .verify_against(
                                &prev_manifest,
                                &state.revoked_dids,
                                &state.equivocators,
                            )?
                            .0
                    }
                };
                if verified_cand.manifest_cid() != existing.manifest_cid() {
                    state.root_equivocated = true;
                    let evidence = RootFaultEvidence {
                        epoch: target_epoch,
                        manifest_hash1: Hash::from(existing.manifest_cid()),
                        manifest_hash2: Hash::from(verified_cand.manifest_cid()),
                        root_did: verified_cand.root_did(),
                    };
                    root_ledger.record_fault_evidence(evidence);
                    return Ok(RootTransitionOutcome::EquivocationDetected { evidence });
                }
            }
            continue;
        }

        if target_epoch < root_ledger.active_epoch() {
            return Err(RootRecoveryError::EpochRollback {
                active_epoch: root_ledger.active_epoch(),
                provided_epoch: target_epoch,
            });
        }

        let verified_new = match tr {
            RootTransitionBundle::Successor(rot) => {
                rot.verify_against(&root_ledger.active_manifest)?
            }
            RootTransitionBundle::GuardianRecovery {
                proposal,
                completed_at_checkpoint_epoch,
            } => {
                let delay = root_ledger.active_manifest.recovery_delay_epochs();
                let elapsed = completed_at_checkpoint_epoch
                    .saturating_sub(proposal.initiated_at_checkpoint_epoch);
                if elapsed < delay {
                    return Err(RootRecoveryError::RecoveryDelayNotElapsed {
                        current_epoch: *completed_at_checkpoint_epoch,
                        ready_at_epoch: proposal
                            .initiated_at_checkpoint_epoch
                            .saturating_add(delay),
                    });
                }
                let (vm, _) = proposal.verify_against(
                    &root_ledger.active_manifest,
                    &state.revoked_dids,
                    &state.equivocators,
                )?;
                state.current_checkpoint_epoch = state
                    .current_checkpoint_epoch
                    .max(*completed_at_checkpoint_epoch);
                vm
            }
        };

        let _ = activate_verified_manifest(
            &mut state,
            &mut registry,
            &mut rotation_ledger,
            &mut root_ledger,
            &mut gossip_key_ring,
            &mut cache,
            verified_new,
        );
        applied_any = true;
    }

    let to_epoch = root_ledger.active_epoch();
    let manifest_cid = root_ledger.active_manifest.manifest_cid();
    if applied_any {
        Ok(RootTransitionOutcome::PartitionHealed {
            from_epoch: start_epoch,
            to_epoch,
            manifest_cid,
        })
    } else {
        Ok(RootTransitionOutcome::Duplicate {
            epoch: to_epoch,
            manifest_cid,
        })
    }
}

/// Monotonically advance `NodeState.current_checkpoint_epoch` and prune expired keys
/// from `GossipKeyRing`. Strictly checkpoint-epoch-measured (zero wall clock).
///
/// Lock order: `state` -> `gossip_key_ring`.
pub fn advance_checkpoint_epoch(
    state_lock: &RwLock<NodeState>,
    gossip_key_ring_lock: &RwLock<GossipKeyRing>,
    new_checkpoint_epoch: u64,
) -> Result<u64, RootRecoveryError> {
    let mut state = state_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;
    let mut key_ring = gossip_key_ring_lock
        .write()
        .map_err(|_| RootRecoveryError::LockPoisoned)?;

    if new_checkpoint_epoch < state.current_checkpoint_epoch {
        return Err(RootRecoveryError::CheckpointEpochRegression {
            current: state.current_checkpoint_epoch,
            provided: new_checkpoint_epoch,
        });
    }
    state.current_checkpoint_epoch = new_checkpoint_epoch;
    key_ring.prune_expired(new_checkpoint_epoch);
    Ok(new_checkpoint_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::DeviceRole;
    use sim_core::compute_successor_commitment;

    fn test_seed(tag: u8, salt: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = tag
                .wrapping_mul(37)
                .wrapping_add(salt.wrapping_mul(17))
                .wrapping_add((i as u8).wrapping_mul(11));
        }
        s
    }

    #[test]
    fn unenrolled_keypair_cannot_trigger_root_equivocation_on_raw_ingest() {
        let topic = b"did:daemon-mesh:root:1".to_vec();
        let root0 = DaemonKeypair::from_seed(1, test_seed(1, 1));
        let root1 = DaemonKeypair::from_seed(1, test_seed(1, 2));
        let root2 = DaemonKeypair::from_seed(1, test_seed(1, 3));
        let outsider = DaemonKeypair::from_seed(1, test_seed(99, 7));
        let outsider_succ = DaemonKeypair::from_seed(1, test_seed(99, 8));
        let dev = DaemonKeypair::from_seed(3, test_seed(3, 1));

        let gk0 = RootTrustManifest::derive_mesh_gossip_key(1, &topic, b"epoch-0");
        let gk1 = RootTrustManifest::derive_mesh_gossip_key(1, &topic, b"epoch-1");
        let gk_alt = RootTrustManifest::derive_mesh_gossip_key(1, &topic, b"epoch-1-alt");
        let gk_out = RootTrustManifest::derive_mesh_gossip_key(1, &topic, b"outsider");

        let mut genesis = RootTrustManifest::new(
            &root0,
            topic.clone(),
            gk0,
            compute_successor_commitment(&root1.public_key_bytes()),
        );
        genesis
            .enroll(
                &root0,
                dev.did(),
                dev.public_key_bytes(),
                [DeviceRole::Actuator],
                1_000,
            )
            .expect("enroll dev");
        genesis.sign(&root0).expect("sign genesis");
        let verified_genesis = genesis.verify().expect("verify genesis");
        let genesis_cid = verified_genesis.manifest_cid();

        let mut m1 = RootTrustManifest::new_for_epoch(
            &root1,
            1,
            genesis_cid,
            topic.clone(),
            gk1,
            compute_successor_commitment(&root2.public_key_bytes()),
        );
        m1.enroll(
            &root1,
            dev.did(),
            dev.public_key_bytes(),
            [DeviceRole::Actuator],
            2_000,
        )
        .expect("enroll dev m1");
        m1.sign(&root1).expect("sign m1");
        let verified_m1 = m1.verify().expect("verify m1");

        let mut ledger = RootTrustLedger::new(verified_genesis);
        ledger.manifests_by_epoch.insert(1, verified_m1.clone());
        ledger.active_manifest = verified_m1.clone();

        let state = NodeState {
            local_clock: 2_000,
            revoked_cids: Vec::new(),
            revoked_dids: Vec::new(),
            trusted_witnesses: Vec::new(),
            trusted_authenticators: Vec::new(),
            known_epochs: Vec::new(),
            equivocators: Vec::new(),
            quorum_k: 2,
            max_chain_depth: 5,
            radius_cm: 300,
            max_witness_age_sec: 60,
            max_presence_age_sec: 60,
            active_root_epoch: 1,
            active_manifest_hash: Hash::from(verified_m1.manifest_cid()),
            active_successor_commitment: Hash::from(verified_m1.successor_commitment()),
            root_equivocated: false,
            recovery_pending: false,
            recovery_start_epoch: 0,
            recovery_delay_epochs: 72,
            current_checkpoint_epoch: 1,
            last_veto_epoch: None,
            veto_cooldown_epochs: 24,
            known_root_manifests: Vec::new(),
        };
        let state_lock = RwLock::new(state);
        let ledger_lock = RwLock::new(ledger);

        // Fresh unenrolled keypair signs an epoch-1 manifest with the same topic tag & genesis CID:
        // MUST fail closed with UntrustedRootManifest and MUST NOT set root_equivocated.
        let mut forged = RootTrustManifest::new_for_epoch(
            &outsider,
            1,
            genesis_cid,
            topic.clone(),
            gk_out,
            compute_successor_commitment(&outsider_succ.public_key_bytes()),
        );
        forged.sign(&outsider).expect("sign forged");

        let err = ingest_root_manifest(&state_lock, &ledger_lock, &forged)
            .expect_err("unenrolled keypair must not trigger root equivocation");
        assert!(matches!(err, RootRecoveryError::UntrustedRootManifest));
        assert!(
            !state_lock.read().expect("state").root_equivocated,
            "root_equivocated must remain false after rejecting unenrolled manifest"
        );

        // By contrast, a conflicting epoch-1 manifest signed by the pre-committed successor root1
        // MUST deterministically detect equivocation and freeze Tier::High.
        let mut conflicting_m1 = RootTrustManifest::new_for_epoch(
            &root1,
            1,
            genesis_cid,
            topic,
            gk_alt,
            compute_successor_commitment(&root2.public_key_bytes()),
        );
        conflicting_m1.sign(&root1).expect("sign conflicting_m1");

        let outcome = ingest_root_manifest(&state_lock, &ledger_lock, &conflicting_m1)
            .expect("committed successor conflict must record equivocation");
        assert!(matches!(
            outcome,
            RootTransitionOutcome::EquivocationDetected { .. }
        ));
        assert!(state_lock.read().expect("state").root_equivocated);
    }
}
