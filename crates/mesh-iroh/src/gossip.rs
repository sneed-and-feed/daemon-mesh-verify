//! Metadata-minimized, fixed-size 256-byte authenticated encrypted CRDT anti-entropy
//! gossip over `iroh-gossip` (`Gossip::builder().spawn(...)`) with bounded overlap
//! key-ring rotation.
//!
//! Every `GossipDelta` (`RevocationNotice`, `FaultEvidenceNotice`, `KeyRotation`,
//! `RootFaultEvidenceNotice`, `RecoveryVetoNotice`) is compact-encoded, padded to 215 bytes,
//! encrypted via a keyed BLAKE3 XOF stream cipher, and authenticated with a 16-byte keyed
//! BLAKE3-MAC under the active `mesh_gossip_key` (`BlindedGossipEnvelope` = 1 B version +
//! 24 B nonce + 215 B ciphertext + 16 B MAC = exact 256 B on wire). Passive observers see
//! fixed-size uniform envelopes with zero cleartext DIDs, sequence numbers, root epochs, or
//! revocation targets.
//!
//! On owner-root rotation, `GossipKeyRing` switches outgoing sealing immediately to the new
//! `mesh_gossip_key` while retaining the previous key in a **bounded overlap ring** (capped
//! at `MAX_GOSSIP_OVERLAP_KEYS = 1` and bounded in checkpoint epochs) that decrypts strictly
//! pre-rotation envelopes during overlap. Envelopes failing authentication are rejected BEFORE
//! acquiring any state, registry, ledger, or cache write lock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::EndpointId;
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::{Gossip, TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, FaultEvidence, KeyRegistry, NodeState, RecoveryVetoBody,
    RevocationBody, RootFaultEvidence, SignedRecoveryVeto, SignedRevocation, Timestamp, WireError,
    blake3_cid, from_dag_cbor, merge_equivocators, merge_revocations, to_dag_cbor, verify_ed25519,
};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::cache::CidCache;
use crate::root_recovery::{RootTrustLedger, apply_recovery_veto};
use crate::rotation::{KeyRotationLedger, KeyRotationRecord, RotationOutcome, apply_key_rotation};
use crate::wire::MAX_FRAME_BYTES;

/// Domain prefix for deterministic per-mesh revocation/equivocation gossip `TopicId` derivation.
pub const REVOCATION_TOPIC_DOMAIN: &[u8] = b"daemon-mesh-revocations/v1";

/// Domain prefix for Ed25519-signed gossip `FaultEvidence` notices.
pub const DOMAIN_GOSSIP_FAULT: &[u8] = b"daemon-mesh/v1/gossip-fault";

/// Domain prefix for Ed25519-signed gossip `RootFaultEvidence` notices.
pub const DOMAIN_GOSSIP_ROOT_FAULT: &[u8] = b"daemon-mesh/v1/gossip-root-fault";

/// Domain separation context for deriving the BLAKE3 XOF stream cipher subkey.
const DOMAIN_GOSSIP_ENC: &str = "daemon-mesh/gossip-enc/v1";

/// Domain separation context for deriving the keyed BLAKE3-MAC subkey.
const DOMAIN_GOSSIP_MAC: &str = "daemon-mesh/gossip-mac/v1";

/// Domain separation context for per-node unique 24-byte gossip nonces.
const DOMAIN_GOSSIP_NONCE: &str = "daemon-mesh/gossip-nonce/v1";

/// Current wire version byte for `BlindedGossipEnvelope`.
pub const BLINDED_GOSSIP_VERSION: u8 = 0x01;

/// Nonce byte length in `BlindedGossipEnvelope`.
pub const BLINDED_GOSSIP_NONCE_BYTES: usize = 24;

/// Fixed padded ciphertext length in `BlindedGossipEnvelope`.
pub const BLINDED_GOSSIP_CIPHERTEXT_BYTES: usize = 215;

/// Truncated keyed BLAKE3-MAC tag length in `BlindedGossipEnvelope` (128-bit security).
pub const BLINDED_GOSSIP_TAG_BYTES: usize = 16;

/// Exact fixed on-wire byte length of every `BlindedGossipEnvelope`:
/// `1 B version + 24 B nonce + 215 B padded ciphertext + 16 B MAC tag = 256 B`.
pub const BLINDED_GOSSIP_WIRE_BYTES: usize =
    1 + BLINDED_GOSSIP_NONCE_BYTES + BLINDED_GOSSIP_CIPHERTEXT_BYTES + BLINDED_GOSSIP_TAG_BYTES;

/// Maximum compact plaintext bytes carried inside the 215 B padded block (`1 B len + <= 214 B`).
pub const BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES: usize = BLINDED_GOSSIP_CIPHERTEXT_BYTES - 1;

/// Strict upper bound on retained previous `mesh_gossip_key`s in `GossipKeyRing`
/// (active key + at most 1 previous overlap key).
pub const MAX_GOSSIP_OVERLAP_KEYS: usize = 1;

/// Default checkpoint-epoch overlap window for decrypting pre-rotation gossip envelopes.
pub const DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS: u64 = 2;

const DELTA_TAG_REVOCATION: u8 = 0x01;
const DELTA_TAG_FAULT: u8 = 0x02;
const DELTA_TAG_ROTATION: u8 = 0x03;
const DELTA_TAG_ROOT_FAULT: u8 = 0x04;
const DELTA_TAG_RECOVERY_VETO: u8 = 0x05;

/// Derive the deterministic 32-byte `TopicId` for a mesh rooted at `root_did_bytes`:
/// `blake3::hash(b"daemon-mesh-revocations/v1" || root_did_bytes)`.
#[must_use]
pub fn revocation_topic_id(root_did_bytes: &[u8]) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REVOCATION_TOPIC_DOMAIN);
    hasher.update(root_did_bytes);
    TopicId::from_bytes(*hasher.finalize().as_bytes())
}

/// Errors emitted by `mesh-iroh` gossip subscription, envelope crypto, or broadcast operations.
#[derive(Debug, Error)]
pub enum GossipError {
    #[error("iroh-gossip API error: {0}")]
    Api(String),
    #[error("gossip DAG-CBOR codec error: {0}")]
    Wire(#[from] WireError),
    #[error("gossip payload size {size} exceeds budget ({limit} B)")]
    PayloadTooLarge { size: usize, limit: usize },
    #[error("gossip cryptographic verification failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("fault evidence is invalid (identical hashes {0})")]
    TrivialFaultEvidence(u64),
    #[error(
        "blinded gossip envelope length {len} does not match fixed {BLINDED_GOSSIP_WIRE_BYTES} B"
    )]
    InvalidEnvelopeLength { len: usize },
    #[error("unsupported blinded gossip envelope version 0x{0:02x}")]
    UnsupportedEnvelopeVersion(u8),
    #[error("blinded gossip envelope MAC authentication failed (wrong key or tampered frame)")]
    AuthenticationFailed,
    #[error(
        "previous overlap key may only decrypt pre-rotation envelopes (delta epoch {delta_epoch} >= active epoch {active_epoch})"
    )]
    PreRotationOverlapViolation { delta_epoch: u64, active_epoch: u64 },
    #[error("malformed blinded gossip plaintext: {0}")]
    MalformedPlaintext(String),
}

/// Entry retained in the bounded gossip key overlap ring after an owner-root rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlapKeyEntry {
    pub root_epoch: u64,
    pub key: [u8; 32],
    /// Maximum checkpoint epoch through which pre-rotation envelopes sealed under this key
    /// remain decryptable (`rotated_at_checkpoint_epoch + overlap_window_epochs`).
    pub valid_until_checkpoint_epoch: u64,
}

/// Bounded ring of symmetric `mesh_gossip_key`s supporting seamless owner-root rotation.
///
/// Outgoing envelopes are ALWAYS sealed under `active_key`. Incoming envelopes try
/// `active_key` first, then any non-expired previous key(s) in `overlap_keys` (bounded to
/// `MAX_GOSSIP_OVERLAP_KEYS`) strictly for pre-rotation deltas. Once expired or evicted by a
/// subsequent rotation, retired keys fail authentication fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipKeyRing {
    active_epoch: u64,
    active_key: [u8; 32],
    overlap_keys: Vec<OverlapKeyEntry>,
    max_overlap_keys: usize,
    overlap_window_epochs: u64,
}

impl GossipKeyRing {
    /// Create a fresh `GossipKeyRing` at `root_epoch` with `initial_key` and default
    /// bounded overlap (`MAX_GOSSIP_OVERLAP_KEYS = 1`, `DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS = 2`).
    #[must_use]
    pub const fn new(root_epoch: u64, initial_key: [u8; 32]) -> Self {
        Self {
            active_epoch: root_epoch,
            active_key: initial_key,
            overlap_keys: Vec::new(),
            max_overlap_keys: MAX_GOSSIP_OVERLAP_KEYS,
            overlap_window_epochs: DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS,
        }
    }

    /// Create a `GossipKeyRing` with an explicit checkpoint-epoch overlap window.
    #[must_use]
    pub const fn with_overlap_window(
        root_epoch: u64,
        initial_key: [u8; 32],
        overlap_window_epochs: u64,
    ) -> Self {
        Self {
            active_epoch: root_epoch,
            active_key: initial_key,
            overlap_keys: Vec::new(),
            max_overlap_keys: MAX_GOSSIP_OVERLAP_KEYS,
            overlap_window_epochs,
        }
    }

    #[must_use]
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    #[must_use]
    pub const fn active_key(&self) -> &[u8; 32] {
        &self.active_key
    }

    #[must_use]
    pub fn overlap_keys(&self) -> &[OverlapKeyEntry] {
        &self.overlap_keys
    }

    #[must_use]
    pub const fn overlap_window_epochs(&self) -> u64 {
        self.overlap_window_epochs
    }

    /// Rotate to `(new_epoch, new_key)`, moving the previous active key into the bounded
    /// overlap ring valid through `current_checkpoint_epoch + overlap_window_epochs`.
    pub fn rotate(&mut self, new_epoch: u64, new_key: [u8; 32], current_checkpoint_epoch: u64) {
        if new_key != self.active_key {
            let entry = OverlapKeyEntry {
                root_epoch: self.active_epoch,
                key: self.active_key,
                valid_until_checkpoint_epoch: current_checkpoint_epoch
                    .saturating_add(self.overlap_window_epochs),
            };
            self.overlap_keys.insert(0, entry);
            self.overlap_keys.truncate(self.max_overlap_keys);
        }
        self.active_epoch = new_epoch;
        self.active_key = new_key;
    }

    /// Evict any overlap key whose checkpoint-epoch window has elapsed.
    pub fn prune_expired(&mut self, current_checkpoint_epoch: u64) {
        self.overlap_keys
            .retain(|entry| current_checkpoint_epoch <= entry.valid_until_checkpoint_epoch);
    }

    /// Authenticate and decrypt `raw` using the active key or a non-expired pre-rotation
    /// overlap key. Returns `(delta, matched_root_epoch, used_overlap_key)`.
    pub fn open_envelope(
        &self,
        raw: &[u8],
        current_checkpoint_epoch: u64,
    ) -> Result<(GossipDelta, u64, bool), GossipError> {
        // 1. Try current active key first.
        match BlindedGossipEnvelope::open(&self.active_key, raw) {
            Ok(delta) => return Ok((delta, self.active_epoch, false)),
            Err(GossipError::AuthenticationFailed) => {}
            Err(other) => return Err(other),
        }

        // 2. Try non-expired pre-rotation keys in the bounded overlap ring.
        for entry in &self.overlap_keys {
            if current_checkpoint_epoch > entry.valid_until_checkpoint_epoch {
                continue;
            }
            match BlindedGossipEnvelope::open(&entry.key, raw) {
                Ok(delta) => {
                    // Enforce pre-rotation scope: a previous overlap key MUST NOT carry
                    // post-rotation root deltas claiming epoch >= active_epoch.
                    if let Some(delta_epoch) = delta.root_epoch_tag()
                        && delta_epoch >= self.active_epoch
                    {
                        return Err(GossipError::PreRotationOverlapViolation {
                            delta_epoch,
                            active_epoch: self.active_epoch,
                        });
                    }
                    return Ok((delta, entry.root_epoch, true));
                }
                Err(GossipError::AuthenticationFailed) => {}
                Err(other) => return Err(other),
            }
        }

        Err(GossipError::AuthenticationFailed)
    }
}

/// Unsigned canonical body of a gossiped equivocation fault notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultEvidenceBody {
    pub reporter: Did,
    pub evidence: FaultEvidence,
    pub timestamp: Timestamp,
}

/// Ed25519-signed gossip notice carrying canonical `sim_core::FaultEvidence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedFaultEvidence {
    pub cid: Cid,
    pub body: FaultEvidenceBody,
    pub signature: serde_bytes_64::SigBytes,
}

/// Unsigned canonical body of a gossiped owner-root equivocation or veto fault notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootFaultEvidenceBody {
    pub reporter: Did,
    pub evidence: RootFaultEvidence,
    /// `true` iff this evidence attests same-epoch root manifest equivocation
    /// (freezes `Tier::High` with `DenyReason::RootEquivocation`); `false` for a
    /// root-signed recovery veto notice.
    pub is_equivocation: bool,
    pub timestamp: Timestamp,
}

/// Ed25519-signed gossip notice carrying canonical `sim_core::RootFaultEvidence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRootFaultEvidence {
    pub cid: Cid,
    pub body: RootFaultEvidenceBody,
    pub signature: serde_bytes_64::SigBytes,
}

mod serde_bytes_64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Fixed 64-byte signature wrapper serialized as a CBOR byte string.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SigBytes(pub [u8; 64]);

    impl Serialize for SigBytes {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&self.0)
        }
    }

    impl<'de> Deserialize<'de> for SigBytes {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            let arr: [u8; 64] = buf.as_slice().try_into().map_err(|_| {
                serde::de::Error::invalid_length(buf.len(), &"exactly 64 signature bytes")
            })?;
            Ok(Self(arr))
        }
    }
}

impl SignedFaultEvidence {
    /// Sign canonical `FaultEvidence` with `reporter`'s `DaemonKeypair`.
    pub fn sign(
        keypair: &DaemonKeypair,
        evidence: FaultEvidence,
        timestamp: Timestamp,
    ) -> Result<Self, GossipError> {
        if evidence.root_hash1 == evidence.root_hash2 {
            return Err(GossipError::TrivialFaultEvidence(evidence.root_hash1));
        }
        let body = FaultEvidenceBody {
            reporter: keypair.did(),
            evidence,
            timestamp,
        };
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_GOSSIP_FAULT, &body_cbor);
        let sig = keypair.sign_bytes(DOMAIN_GOSSIP_FAULT, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature: serde_bytes_64::SigBytes(sig),
        })
    }

    /// Verify BLAKE3 CID, Ed25519 signature, and non-triviality (`root_hash1 != root_hash2`).
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), GossipError> {
        if self.body.evidence.root_hash1 == self.body.evidence.root_hash2 {
            return Err(GossipError::TrivialFaultEvidence(
                self.body.evidence.root_hash1,
            ));
        }
        let vk = registry
            .get(self.body.reporter)
            .ok_or(CryptoError::UnknownSigner(self.body.reporter))?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_GOSSIP_FAULT, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            }
            .into());
        }
        verify_ed25519(
            vk,
            self.body.reporter,
            DOMAIN_GOSSIP_FAULT,
            &self.cid,
            &body_cbor,
            &self.signature.0,
        )?;
        Ok(())
    }
}

impl SignedRootFaultEvidence {
    /// Sign canonical `RootFaultEvidence` with `reporter`'s `DaemonKeypair`.
    pub fn sign(
        keypair: &DaemonKeypair,
        evidence: RootFaultEvidence,
        is_equivocation: bool,
        timestamp: Timestamp,
    ) -> Result<Self, GossipError> {
        if evidence.manifest_hash1 == evidence.manifest_hash2 {
            return Err(GossipError::TrivialFaultEvidence(evidence.manifest_hash1));
        }
        let body = RootFaultEvidenceBody {
            reporter: keypair.did(),
            evidence,
            is_equivocation,
            timestamp,
        };
        let body_cbor = to_dag_cbor(&body)?;
        let cid = blake3_cid(DOMAIN_GOSSIP_ROOT_FAULT, &body_cbor);
        let sig = keypair.sign_bytes(DOMAIN_GOSSIP_ROOT_FAULT, &cid, &body_cbor);
        Ok(Self {
            cid,
            body,
            signature: serde_bytes_64::SigBytes(sig),
        })
    }

    /// Verify BLAKE3 CID, Ed25519 signature, and non-triviality (`manifest_hash1 != manifest_hash2`).
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), GossipError> {
        if self.body.evidence.manifest_hash1 == self.body.evidence.manifest_hash2 {
            return Err(GossipError::TrivialFaultEvidence(
                self.body.evidence.manifest_hash1,
            ));
        }
        let vk = registry
            .get(self.body.reporter)
            .ok_or(CryptoError::UnknownSigner(self.body.reporter))?;
        let body_cbor = to_dag_cbor(&self.body)?;
        let computed = blake3_cid(DOMAIN_GOSSIP_ROOT_FAULT, &body_cbor);
        if computed != self.cid {
            return Err(CryptoError::CidMismatch {
                expected: self.cid,
                computed,
            }
            .into());
        }
        verify_ed25519(
            vk,
            self.body.reporter,
            DOMAIN_GOSSIP_ROOT_FAULT,
            &self.cid,
            &body_cbor,
            &self.signature.0,
        )?;
        Ok(())
    }
}

/// Signed CRDT delta broadcast over `iroh-gossip` inside a fixed-size 256 B `BlindedGossipEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "delta", rename_all = "camelCase")]
pub enum GossipDelta {
    /// Monotonic CID/DID revocation notice (`sim_core::SignedRevocation`).
    RevocationNotice(SignedRevocation),
    /// Monotonic equivocation quarantine notice (`sim_core::FaultEvidence`).
    FaultEvidenceNotice(SignedFaultEvidence),
    /// Authenticated offline Ed25519 key rotation record (`KeyRotationRecord`).
    KeyRotation(KeyRotationRecord),
    /// Signed owner-root equivocation or veto fault evidence (`sim_core::RootFaultEvidence`).
    RootFaultEvidenceNotice(SignedRootFaultEvidence),
    /// Signed active-root recovery veto cancelling a pending guardian recovery (`sim_core::SignedRecoveryVeto`).
    RecoveryVetoNotice(SignedRecoveryVeto),
}

impl GossipDelta {
    /// Return the root epoch tag carried by root-level deltas (if any) for pre-rotation overlap enforcement.
    #[must_use]
    pub const fn root_epoch_tag(&self) -> Option<u64> {
        match self {
            Self::RootFaultEvidenceNotice(rf) => Some(rf.body.evidence.epoch),
            Self::RecoveryVetoNotice(veto) => Some(veto.body.epoch),
            Self::RevocationNotice(_) | Self::FaultEvidenceNotice(_) | Self::KeyRotation(_) => None,
        }
    }

    /// Encode to canonical DAG-CBOR, enforcing `MAX_FRAME_BYTES`.
    pub fn encode_cbor(&self) -> Result<Bytes, GossipError> {
        let raw = to_dag_cbor(self)?;
        if raw.len() > MAX_FRAME_BYTES {
            return Err(GossipError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_FRAME_BYTES,
            });
        }
        Ok(Bytes::from(raw))
    }

    /// Decode from canonical DAG-CBOR, enforcing `MAX_FRAME_BYTES` BEFORE decode.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, GossipError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(GossipError::PayloadTooLarge {
                size: bytes.len(),
                limit: MAX_FRAME_BYTES,
            });
        }
        Ok(from_dag_cbor(bytes)?)
    }

    /// Compact deterministic binary encoding tailored to fit inside the 214 B plaintext budget
    /// of a fixed 256-byte `BlindedGossipEnvelope`.
    pub fn encode_compact(&self) -> Result<Vec<u8>, GossipError> {
        let mut out = Vec::with_capacity(160);
        match self {
            Self::RevocationNotice(rev) => {
                out.push(DELTA_TAG_REVOCATION);
                out.extend_from_slice(rev.cid.as_bytes());
                let mut flags = 0u8;
                if rev.body.target_cid.is_some() {
                    flags |= 0x01;
                }
                if rev.body.target_did.is_some() {
                    flags |= 0x02;
                }
                out.push(flags);
                if let Some(cid) = rev.body.target_cid {
                    out.extend_from_slice(cid.as_bytes());
                }
                if let Some(did) = rev.body.target_did {
                    encode_leb128(did, &mut out);
                }
                encode_leb128(rev.body.issuer, &mut out);
                encode_leb128(rev.body.timestamp, &mut out);
                out.extend_from_slice(&rev.signature);
            }
            Self::FaultEvidenceNotice(fault) => {
                out.push(DELTA_TAG_FAULT);
                out.extend_from_slice(fault.cid.as_bytes());
                encode_leb128(fault.body.reporter, &mut out);
                encode_leb128(fault.body.evidence.actor, &mut out);
                encode_leb128(fault.body.evidence.seq, &mut out);
                encode_leb128(fault.body.evidence.root_hash1, &mut out);
                encode_leb128(fault.body.evidence.root_hash2, &mut out);
                encode_leb128(fault.body.timestamp, &mut out);
                out.extend_from_slice(&fault.signature.0);
            }
            Self::KeyRotation(rec) => {
                out.push(DELTA_TAG_ROTATION);
                let has_retiring_sig = rec.sig_by_retiring != [0u8; 64];
                let has_root_sig = rec.sig_by_root.is_some();
                let mut flags = 0u8;
                if has_retiring_sig {
                    flags |= 0x01;
                }
                if has_root_sig {
                    flags |= 0x02;
                }
                out.push(flags);
                encode_leb128(rec.did, &mut out);
                encode_leb128(rec.seq, &mut out);
                out.extend_from_slice(&rec.old_pubkey);
                out.extend_from_slice(&rec.new_pubkey);
                encode_leb128(rec.timestamp, &mut out);
                if has_retiring_sig {
                    out.extend_from_slice(&rec.sig_by_retiring);
                }
                if let Some(root_sig) = rec.sig_by_root {
                    out.extend_from_slice(&root_sig);
                }
            }
            Self::RootFaultEvidenceNotice(rf) => {
                out.push(DELTA_TAG_ROOT_FAULT);
                out.extend_from_slice(rf.cid.as_bytes());
                out.push(u8::from(rf.body.is_equivocation));
                encode_leb128(rf.body.reporter, &mut out);
                encode_leb128(rf.body.evidence.epoch, &mut out);
                encode_leb128(rf.body.evidence.manifest_hash1, &mut out);
                encode_leb128(rf.body.evidence.manifest_hash2, &mut out);
                encode_leb128(rf.body.evidence.root_did, &mut out);
                encode_leb128(rf.body.timestamp, &mut out);
                out.extend_from_slice(&rf.signature.0);
            }
            Self::RecoveryVetoNotice(veto) => {
                out.push(DELTA_TAG_RECOVERY_VETO);
                out.extend_from_slice(veto.cid.as_bytes());
                encode_leb128(veto.body.root_did, &mut out);
                encode_leb128(veto.body.epoch, &mut out);
                out.extend_from_slice(veto.body.target_manifest_cid.as_bytes());
                encode_leb128(veto.body.veto_checkpoint_epoch, &mut out);
                out.extend_from_slice(&veto.signature);
            }
        }
        if out.len() > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
            return Err(GossipError::PayloadTooLarge {
                size: out.len(),
                limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
            });
        }
        Ok(out)
    }

    /// Decode a compact binary `GossipDelta` produced by [`GossipDelta::encode_compact`].
    pub fn decode_compact(bytes: &[u8]) -> Result<Self, GossipError> {
        let mut cursor = bytes;
        let tag = take_u8(&mut cursor)?;
        let delta = match tag {
            DELTA_TAG_REVOCATION => {
                let cid = Cid(take_fixed::<32>(&mut cursor)?);
                let flags = take_u8(&mut cursor)?;
                if (flags & !0x03) != 0 {
                    return Err(GossipError::MalformedPlaintext(format!(
                        "invalid revocation flags 0x{flags:02x}"
                    )));
                }
                let target_cid = if (flags & 0x01) != 0 {
                    Some(Cid(take_fixed::<32>(&mut cursor)?))
                } else {
                    None
                };
                let target_did = if (flags & 0x02) != 0 {
                    Some(decode_leb128(&mut cursor)?)
                } else {
                    None
                };
                let issuer = decode_leb128(&mut cursor)?;
                let timestamp = decode_leb128(&mut cursor)?;
                let signature = take_fixed::<64>(&mut cursor)?;
                Self::RevocationNotice(SignedRevocation {
                    cid,
                    body: RevocationBody {
                        target_cid,
                        target_did,
                        issuer,
                        timestamp,
                    },
                    signature,
                })
            }
            DELTA_TAG_FAULT => {
                let cid = Cid(take_fixed::<32>(&mut cursor)?);
                let reporter = decode_leb128(&mut cursor)?;
                let actor = decode_leb128(&mut cursor)?;
                let seq = decode_leb128(&mut cursor)?;
                let root_hash1 = decode_leb128(&mut cursor)?;
                let root_hash2 = decode_leb128(&mut cursor)?;
                let timestamp = decode_leb128(&mut cursor)?;
                let signature = serde_bytes_64::SigBytes(take_fixed::<64>(&mut cursor)?);
                Self::FaultEvidenceNotice(SignedFaultEvidence {
                    cid,
                    body: FaultEvidenceBody {
                        reporter,
                        evidence: FaultEvidence {
                            actor,
                            seq,
                            root_hash1,
                            root_hash2,
                        },
                        timestamp,
                    },
                    signature,
                })
            }
            DELTA_TAG_ROTATION => {
                let flags = take_u8(&mut cursor)?;
                if (flags & !0x03) != 0 {
                    return Err(GossipError::MalformedPlaintext(format!(
                        "invalid rotation flags 0x{flags:02x}"
                    )));
                }
                let did = decode_leb128(&mut cursor)?;
                let seq = decode_leb128(&mut cursor)?;
                let old_pubkey = take_fixed::<32>(&mut cursor)?;
                let new_pubkey = take_fixed::<32>(&mut cursor)?;
                let timestamp = decode_leb128(&mut cursor)?;
                let sig_by_retiring = if (flags & 0x01) != 0 {
                    take_fixed::<64>(&mut cursor)?
                } else {
                    [0u8; 64]
                };
                let sig_by_root = if (flags & 0x02) != 0 {
                    Some(take_fixed::<64>(&mut cursor)?)
                } else {
                    None
                };
                Self::KeyRotation(KeyRotationRecord {
                    did,
                    seq,
                    old_pubkey,
                    new_pubkey,
                    timestamp,
                    sig_by_retiring,
                    sig_by_root,
                })
            }
            DELTA_TAG_ROOT_FAULT => {
                let cid = Cid(take_fixed::<32>(&mut cursor)?);
                let is_eq_byte = take_u8(&mut cursor)?;
                let is_equivocation = match is_eq_byte {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(GossipError::MalformedPlaintext(format!(
                            "invalid root fault flag 0x{other:02x}"
                        )));
                    }
                };
                let reporter = decode_leb128(&mut cursor)?;
                let epoch = decode_leb128(&mut cursor)?;
                let manifest_hash1 = decode_leb128(&mut cursor)?;
                let manifest_hash2 = decode_leb128(&mut cursor)?;
                let root_did = decode_leb128(&mut cursor)?;
                let timestamp = decode_leb128(&mut cursor)?;
                let signature = serde_bytes_64::SigBytes(take_fixed::<64>(&mut cursor)?);
                Self::RootFaultEvidenceNotice(SignedRootFaultEvidence {
                    cid,
                    body: RootFaultEvidenceBody {
                        reporter,
                        evidence: RootFaultEvidence {
                            epoch,
                            manifest_hash1,
                            manifest_hash2,
                            root_did,
                        },
                        is_equivocation,
                        timestamp,
                    },
                    signature,
                })
            }
            DELTA_TAG_RECOVERY_VETO => {
                let cid = Cid(take_fixed::<32>(&mut cursor)?);
                let root_did = decode_leb128(&mut cursor)?;
                let epoch = decode_leb128(&mut cursor)?;
                let target_manifest_cid = Cid(take_fixed::<32>(&mut cursor)?);
                let veto_checkpoint_epoch = decode_leb128(&mut cursor)?;
                let signature = take_fixed::<64>(&mut cursor)?;
                Self::RecoveryVetoNotice(SignedRecoveryVeto {
                    cid,
                    body: RecoveryVetoBody {
                        root_did,
                        epoch,
                        target_manifest_cid,
                        veto_checkpoint_epoch,
                    },
                    signature,
                })
            }
            other => {
                return Err(GossipError::MalformedPlaintext(format!(
                    "unknown compact gossip delta tag 0x{other:02x}"
                )));
            }
        };

        if !cursor.is_empty() {
            return Err(GossipError::MalformedPlaintext(format!(
                "trailing {} bytes in compact gossip delta",
                cursor.len()
            )));
        }
        Ok(delta)
    }
}

/// Fixed-size **256-byte** authenticated encrypted gossip envelope:
/// `[version: 1 B][nonce: 24 B][padded_ciphertext: 215 B][mac_tag: 16 B]`.
///
/// Uses `blake3::derive_key` for domain-separated encryption and MAC subkeys,
/// keyed BLAKE3 XOF stream encryption, and Encrypt-then-MAC with keyed BLAKE3-MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindedGossipEnvelope {
    pub version: u8,
    pub nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    pub ciphertext: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    pub tag: [u8; BLINDED_GOSSIP_TAG_BYTES],
}

impl BlindedGossipEnvelope {
    fn derive_subkeys(mesh_gossip_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let enc_key = blake3::derive_key(DOMAIN_GOSSIP_ENC, mesh_gossip_key);
        let mac_key = blake3::derive_key(DOMAIN_GOSSIP_MAC, mesh_gossip_key);
        (enc_key, mac_key)
    }

    fn keystream(
        enc_key: &[u8; 32],
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
    ) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] {
        let mut xof = blake3::Hasher::new_keyed(enc_key);
        xof.update(&[version]);
        xof.update(nonce);
        let mut stream = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        xof.finalize_xof().fill(&mut stream);
        stream
    }

    fn compute_mac(
        mac_key: &[u8; 32],
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(mac_key);
        hasher.update(&[version]);
        hasher.update(nonce);
        hasher.update(ciphertext);
        let digest = hasher.finalize();
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_TAG_BYTES]);
        tag
    }

    /// Seal `delta` into a fixed-size 256-byte authenticated encrypted envelope under `mesh_gossip_key`.
    pub fn seal(
        mesh_gossip_key: &[u8; 32],
        nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
        delta: &GossipDelta,
    ) -> Result<Self, GossipError> {
        let plain = delta.encode_compact()?;
        debug_assert!(plain.len() <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);

        let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        padded[0] = plain.len() as u8;
        padded[1..1 + plain.len()].copy_from_slice(&plain);

        let (enc_key, mac_key) = Self::derive_subkeys(mesh_gossip_key);
        let stream = Self::keystream(&enc_key, BLINDED_GOSSIP_VERSION, &nonce);

        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
            ciphertext[i] = padded[i] ^ stream[i];
        }

        let tag = Self::compute_mac(&mac_key, BLINDED_GOSSIP_VERSION, &nonce, &ciphertext);
        Ok(Self {
            version: BLINDED_GOSSIP_VERSION,
            nonce,
            ciphertext,
            tag,
        })
    }

    /// Serialize to exact 256-byte on-wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BLINDED_GOSSIP_WIRE_BYTES] {
        let mut out = [0u8; BLINDED_GOSSIP_WIRE_BYTES];
        out[0] = self.version;
        out[1..1 + BLINDED_GOSSIP_NONCE_BYTES].copy_from_slice(&self.nonce);
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        out[ct_start..tag_start].copy_from_slice(&self.ciphertext);
        out[tag_start..].copy_from_slice(&self.tag);
        out
    }

    /// Parse a raw 256-byte wire buffer into structural fields without authenticating.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, GossipError> {
        if raw.len() != BLINDED_GOSSIP_WIRE_BYTES {
            return Err(GossipError::InvalidEnvelopeLength { len: raw.len() });
        }
        let version = raw[0];
        if version != BLINDED_GOSSIP_VERSION {
            return Err(GossipError::UnsupportedEnvelopeVersion(version));
        }
        let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        nonce.copy_from_slice(&raw[1..ct_start]);
        ciphertext.copy_from_slice(&raw[ct_start..tag_start]);
        tag.copy_from_slice(&raw[tag_start..]);
        Ok(Self {
            version,
            nonce,
            ciphertext,
            tag,
        })
    }

    /// Verify the 16-byte keyed BLAKE3-MAC in constant time, decrypt the 215-byte padded block,
    /// validate zero padding, and decode the inner `GossipDelta`.
    pub fn open(mesh_gossip_key: &[u8; 32], raw: &[u8]) -> Result<GossipDelta, GossipError> {
        let env = Self::from_bytes(raw)?;
        let (enc_key, mac_key) = Self::derive_subkeys(mesh_gossip_key);
        let expected_tag = Self::compute_mac(&mac_key, env.version, &env.nonce, &env.ciphertext);
        if !ct_eq_16(&expected_tag, &env.tag) {
            return Err(GossipError::AuthenticationFailed);
        }

        let stream = Self::keystream(&enc_key, env.version, &env.nonce);
        let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
            padded[i] = env.ciphertext[i] ^ stream[i];
        }

        let plain_len = usize::from(padded[0]);
        if plain_len == 0 || plain_len > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
            return Err(GossipError::MalformedPlaintext(format!(
                "invalid padded plaintext length {plain_len}"
            )));
        }
        if padded[1 + plain_len..].iter().any(|&b| b != 0) {
            return Err(GossipError::MalformedPlaintext(
                "non-zero padding bytes detected".to_owned(),
            ));
        }

        GossipDelta::decode_compact(&padded[1..1 + plain_len])
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn encode_leb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_leb128(cursor: &mut &[u8]) -> Result<u64, GossipError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        let byte = take_u8(cursor)?;
        if i == 9 && (byte & 0xFE) != 0 {
            return Err(GossipError::MalformedPlaintext(
                "LEB128 u64 overflow".to_owned(),
            ));
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(GossipError::MalformedPlaintext(
        "unterminated LEB128 integer".to_owned(),
    ))
}

fn take_u8(cursor: &mut &[u8]) -> Result<u8, GossipError> {
    let (&first, rest) = cursor
        .split_first()
        .ok_or_else(|| GossipError::MalformedPlaintext("unexpected EOF".to_owned()))?;
    *cursor = rest;
    Ok(first)
}

fn take_fixed<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], GossipError> {
    if cursor.len() < N {
        return Err(GossipError::MalformedPlaintext(format!(
            "expected {N} bytes, got {}",
            cursor.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&cursor[..N]);
    *cursor = &cursor[N..];
    Ok(arr)
}

/// Convergence and verification telemetry tracked by the gossip ingestion worker.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GossipMetrics {
    pub received_messages: u64,
    pub applied_revocations: u64,
    pub applied_faults: u64,
    pub applied_rotations: u64,
    pub rotation_equivocations: u64,
    pub applied_root_faults: u64,
    pub applied_recovery_vetoes: u64,
    pub overlap_key_decryptions: u64,
    pub rejected_invalid_messages: u64,
    pub neighbor_up_events: u64,
    pub last_applied_unix_ms: Option<u64>,
}

/// Active gossip topic handle bound to a node's shared `NodeState`, `KeyRegistry`,
/// `RootTrustLedger`, and bounded `GossipKeyRing`.
#[derive(Debug)]
pub struct GossipHandle {
    gossip: Gossip,
    topic_id: TopicId,
    sender: GossipSender,
    key_ring: Arc<RwLock<GossipKeyRing>>,
    nonce_seed: [u8; 32],
    nonce_counter: AtomicU64,
    metrics: Arc<RwLock<GossipMetrics>>,
    state_version_rx: watch::Receiver<u64>,
    worker: JoinHandle<()>,
}

impl GossipHandle {
    /// Subscribe to `topic_id` with `bootstrap` peers and spawn the authenticated-decryption,
    /// signature-verifying CRDT merge, key-rotation, and root-recovery background task.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_and_spawn(
        gossip: Gossip,
        topic_id: TopicId,
        bootstrap: Vec<EndpointId>,
        local_endpoint_id: EndpointId,
        key_ring: Arc<RwLock<GossipKeyRing>>,
        state: Arc<RwLock<NodeState>>,
        registry: Arc<RwLock<KeyRegistry>>,
        rotation_ledger: Arc<RwLock<KeyRotationLedger>>,
        root_ledger: Arc<RwLock<RootTrustLedger>>,
        cache: Arc<RwLock<CidCache>>,
    ) -> Result<Self, GossipError> {
        let topic = gossip
            .subscribe(topic_id, bootstrap)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))?;
        let (sender, mut receiver) = topic.split();
        let metrics = Arc::new(RwLock::new(GossipMetrics::default()));
        let (version_tx, version_rx) = watch::channel(0u64);

        let initial_key = key_ring
            .read()
            .map(|kr| *kr.active_key())
            .unwrap_or([0u8; 32]);
        let mut nonce_material = Vec::with_capacity(80);
        nonce_material.extend_from_slice(&initial_key);
        nonce_material.extend_from_slice(local_endpoint_id.as_bytes());
        let boot_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        nonce_material.extend_from_slice(&boot_nanos.to_le_bytes());
        let nonce_seed = blake3::derive_key(DOMAIN_GOSSIP_NONCE, &nonce_material);

        let metrics_bg = Arc::clone(&metrics);
        let key_ring_bg = Arc::clone(&key_ring);
        let worker = tokio::spawn(async move {
            let mut version: u64 = 0;
            while let Some(item) = receiver.next().await {
                match item {
                    Ok(Event::NeighborUp(peer)) => {
                        debug!(%peer, "gossip neighbor up");
                        if let Ok(mut m) = metrics_bg.write() {
                            m.neighbor_up_events = m.neighbor_up_events.saturating_add(1);
                        }
                        version = version.saturating_add(1);
                        let _ = version_tx.send(version);
                    }
                    Ok(Event::NeighborDown(peer)) => {
                        debug!(%peer, "gossip neighbor down");
                    }
                    Ok(Event::Lagged) => {
                        warn!("gossip receiver lagged on revocation topic");
                    }
                    Ok(Event::Received(msg)) => {
                        if let Ok(mut m) = metrics_bg.write() {
                            m.received_messages = m.received_messages.saturating_add(1);
                        }

                        // Step 1: Snapshot GossipKeyRing + current_checkpoint_epoch, then verify
                        // fixed 256 B envelope MAC & decrypt BEFORE acquiring ANY write lock!
                        let key_ring_snap = match key_ring_bg.read() {
                            Ok(kr) => kr.clone(),
                            Err(_) => continue,
                        };
                        let current_cp = match state.read() {
                            Ok(st) => st.current_checkpoint_epoch,
                            Err(_) => continue,
                        };

                        let (delta, used_overlap) = match key_ring_snap
                            .open_envelope(&msg.content, current_cp)
                        {
                            Ok((d, _matched_epoch, overlap)) => (d, overlap),
                            Err(err) => {
                                warn!(error = %err, "rejected unauthenticated or malformed blinded gossip envelope");
                                if let Ok(mut m) = metrics_bg.write() {
                                    m.rejected_invalid_messages =
                                        m.rejected_invalid_messages.saturating_add(1);
                                }
                                version = version.saturating_add(1);
                                let _ = version_tx.send(version);
                                continue;
                            }
                        };

                        if used_overlap && let Ok(mut m) = metrics_bg.write() {
                            m.overlap_key_decryptions = m.overlap_key_decryptions.saturating_add(1);
                        }

                        // Step 2 & 3: Verify Ed25519 signature and apply CRDT / rotation / root update.
                        enum AppliedKind {
                            Revocation,
                            Fault,
                            Rotation,
                            RotationEquivocation,
                            RootFault,
                            RecoveryVeto,
                            Duplicate,
                        }

                        let outcome: Result<AppliedKind, String> = match delta {
                            GossipDelta::RevocationNotice(rev) => {
                                let reg_snapshot = match registry.read() {
                                    Ok(r) => r.clone(),
                                    Err(_) => continue,
                                };
                                match rev.verify_with_registry(&reg_snapshot) {
                                    Ok(()) => {
                                        let cids: Vec<u64> = rev
                                            .body
                                            .target_cid
                                            .into_iter()
                                            .map(|c| c.to_hash53())
                                            .collect();
                                        let dids: Vec<Did> =
                                            rev.body.target_did.into_iter().collect();
                                        if let Ok(mut st) = state.write() {
                                            *st = merge_revocations(&st, &cids, &dids);
                                            Ok(AppliedKind::Revocation)
                                        } else {
                                            Err("state-lock-poisoned".to_owned())
                                        }
                                    }
                                    Err(err) => Err(err.to_string()),
                                }
                            }
                            GossipDelta::FaultEvidenceNotice(fault) => {
                                let reg_snapshot = match registry.read() {
                                    Ok(r) => r.clone(),
                                    Err(_) => continue,
                                };
                                match fault.verify_with_registry(&reg_snapshot) {
                                    Ok(()) => {
                                        if let Ok(mut st) = state.write() {
                                            *st = merge_equivocators(
                                                &st,
                                                &[fault.body.evidence.actor],
                                            );
                                            Ok(AppliedKind::Fault)
                                        } else {
                                            Err("state-lock-poisoned".to_owned())
                                        }
                                    }
                                    Err(err) => Err(err.to_string()),
                                }
                            }
                            GossipDelta::KeyRotation(record) => {
                                match apply_key_rotation(
                                    &state,
                                    &registry,
                                    &rotation_ledger,
                                    &cache,
                                    &record,
                                ) {
                                    Ok(RotationOutcome::Applied { .. }) => {
                                        Ok(AppliedKind::Rotation)
                                    }
                                    Ok(RotationOutcome::EquivocationQuarantined { .. }) => {
                                        Ok(AppliedKind::RotationEquivocation)
                                    }
                                    Ok(RotationOutcome::Duplicate { .. }) => {
                                        Ok(AppliedKind::Duplicate)
                                    }
                                    Err(err) => Err(err.to_string()),
                                }
                            }
                            GossipDelta::RootFaultEvidenceNotice(rf) => {
                                let reg_snapshot = match registry.read() {
                                    Ok(r) => r.clone(),
                                    Err(_) => continue,
                                };
                                match rf.verify_with_registry(&reg_snapshot) {
                                    Ok(()) => {
                                        // Lock order: state -> root_ledger.
                                        match (state.write(), root_ledger.write()) {
                                            (Ok(mut st), Ok(mut rl)) => {
                                                if rf.body.is_equivocation {
                                                    st.root_equivocated = true;
                                                }
                                                rl.record_fault_evidence(rf.body.evidence);
                                                Ok(AppliedKind::RootFault)
                                            }
                                            _ => Err("root-fault-lock-poisoned".to_owned()),
                                        }
                                    }
                                    Err(err) => Err(err.to_string()),
                                }
                            }
                            GossipDelta::RecoveryVetoNotice(veto) => {
                                match apply_recovery_veto(&state, &root_ledger, &veto) {
                                    Ok(_evidence) => Ok(AppliedKind::RecoveryVeto),
                                    Err(err) => Err(err.to_string()),
                                }
                            }
                        };

                        match outcome {
                            Ok(AppliedKind::Duplicate) => {}
                            Ok(kind) => {
                                let now_ms = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_or(0, |d| d.as_millis() as u64);
                                if let Ok(mut m) = metrics_bg.write() {
                                    match kind {
                                        AppliedKind::Revocation => {
                                            m.applied_revocations =
                                                m.applied_revocations.saturating_add(1);
                                        }
                                        AppliedKind::Fault => {
                                            m.applied_faults = m.applied_faults.saturating_add(1);
                                        }
                                        AppliedKind::Rotation => {
                                            m.applied_rotations =
                                                m.applied_rotations.saturating_add(1);
                                        }
                                        AppliedKind::RotationEquivocation => {
                                            m.rotation_equivocations =
                                                m.rotation_equivocations.saturating_add(1);
                                            m.applied_faults = m.applied_faults.saturating_add(1);
                                        }
                                        AppliedKind::RootFault => {
                                            m.applied_root_faults =
                                                m.applied_root_faults.saturating_add(1);
                                        }
                                        AppliedKind::RecoveryVeto => {
                                            m.applied_recovery_vetoes =
                                                m.applied_recovery_vetoes.saturating_add(1);
                                        }
                                        AppliedKind::Duplicate => {}
                                    }
                                    m.last_applied_unix_ms = Some(now_ms);
                                }
                                version = version.saturating_add(1);
                                let _ = version_tx.send(version);
                            }
                            Err(err) => {
                                warn!(error = %err, "rejected invalid gossip delta");
                                if let Ok(mut m) = metrics_bg.write() {
                                    m.rejected_invalid_messages =
                                        m.rejected_invalid_messages.saturating_add(1);
                                }
                                version = version.saturating_add(1);
                                let _ = version_tx.send(version);
                            }
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "gossip receiver stream ended");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            gossip,
            topic_id,
            sender,
            key_ring,
            nonce_seed,
            nonce_counter: AtomicU64::new(1),
            metrics,
            state_version_rx: version_rx,
            worker,
        })
    }

    fn next_nonce(&self) -> [u8; BLINDED_GOSSIP_NONCE_BYTES] {
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = blake3::Hasher::new_keyed(&self.nonce_seed);
        hasher.update(&seq.to_le_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        nonce.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_NONCE_BYTES]);
        nonce
    }

    /// Return a cloned snapshot of this handle's bounded `GossipKeyRing`.
    #[must_use]
    pub fn key_ring_snapshot(&self) -> GossipKeyRing {
        self.key_ring.read().expect("key_ring lock").clone()
    }

    /// Seal `delta` into an exact 256-byte `BlindedGossipEnvelope` using this node's active `mesh_gossip_key`.
    pub fn seal_delta(&self, delta: &GossipDelta) -> Result<BlindedGossipEnvelope, GossipError> {
        let active_key = *self.key_ring.read().expect("key_ring lock").active_key();
        let nonce = self.next_nonce();
        BlindedGossipEnvelope::seal(&active_key, nonce, delta)
    }

    /// Seal `delta` into an exact 256-byte `BlindedGossipEnvelope` using an explicit 32-byte key
    /// (e.g., to test pre-rotation overlap delivery or wrong-key rejection).
    pub fn seal_delta_with_key(
        &self,
        key: &[u8; 32],
        delta: &GossipDelta,
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let nonce = self.next_nonce();
        BlindedGossipEnvelope::seal(key, nonce, delta)
    }

    /// Return the underlying `iroh_gossip::Gossip` protocol handle.
    #[must_use]
    pub const fn protocol(&self) -> &Gossip {
        &self.gossip
    }

    /// Return the deterministic `TopicId` subscribed by this handle.
    #[must_use]
    pub const fn topic_id(&self) -> TopicId {
        self.topic_id
    }

    /// Return a snapshot of gossip convergence and verification metrics.
    #[must_use]
    pub fn metrics(&self) -> GossipMetrics {
        self.metrics
            .read()
            .map_or_else(|_| GossipMetrics::default(), |m| *m)
    }

    /// Return a watch receiver incremented on every neighbor-up, applied delta, or rejected message.
    #[must_use]
    pub fn subscribe_state_version(&self) -> watch::Receiver<u64> {
        self.state_version_rx.clone()
    }

    /// Add additional peer `EndpointId`s to this gossip topic swarm.
    pub async fn join_peers(&self, peers: Vec<EndpointId>) -> Result<(), GossipError> {
        self.sender
            .join_peers(peers)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))
    }

    /// Broadcast a raw pre-sealed gossip frame across the gossip swarm (e.g., to inspect
    /// exact 256-byte wire envelopes or verify overlap/wrong-key handling).
    pub async fn broadcast_raw_envelope(&self, raw: Bytes) -> Result<(), GossipError> {
        self.sender
            .broadcast(raw)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))
    }

    /// Broadcast a signed `sim_core::SignedRevocation` inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::RevocationNotice(revocation))?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await
    }

    /// Broadcast a signed `SignedFaultEvidence` inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_fault_evidence(
        &self,
        evidence: SignedFaultEvidence,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::FaultEvidenceNotice(evidence))?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await
    }

    /// Broadcast an authenticated `KeyRotationRecord` inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_key_rotation(
        &self,
        record: KeyRotationRecord,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::KeyRotation(record))?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await
    }

    /// Broadcast signed `SignedRootFaultEvidence` inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_root_fault_evidence(
        &self,
        evidence: SignedRootFaultEvidence,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::RootFaultEvidenceNotice(evidence))?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await
    }

    /// Broadcast an active-root-signed `SignedRecoveryVeto` inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_recovery_veto(
        &self,
        veto: SignedRecoveryVeto,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::RecoveryVetoNotice(veto))?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await
    }

    /// Stop the background gossip ingestion worker cleanly.
    pub fn abort_worker(&self) {
        self.worker.abort();
    }
}

impl Drop for GossipHandle {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed(did: Did, salt: u8) -> [u8; 32] {
        let mut buf = [0u8; 9];
        buf[..8].copy_from_slice(&did.to_le_bytes());
        buf[8] = salt;
        *blake3::hash(&buf).as_bytes()
    }

    #[test]
    fn blinded_envelope_is_exact_256b_for_all_deltas_and_hides_cleartext() {
        let key = blake3::derive_key("test/gossip-key", b"mesh-1");
        let wrong_key = blake3::derive_key("test/gossip-key", b"mesh-2");

        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 1));
        let kp_dev = DaemonKeypair::from_seed(3, test_seed(3, 1));
        let kp_dev_new = DaemonKeypair::from_seed(3, test_seed(3, 2));
        let target_cid = blake3_cid(b"test/target", b"secret-delegation-cid-material");
        let target_manifest_cid = blake3_cid(b"test/root-manifest", b"secret-target-manifest-cid");

        let rev = SignedRevocation::sign(
            &kp_root,
            RevocationBody {
                target_cid: Some(target_cid),
                target_did: Some(0x1122_3344_5566_7788),
                issuer: 1,
                timestamp: 1_700_000_000,
            },
        )
        .expect("sign rev");
        let fault = SignedFaultEvidence::sign(
            &kp_root,
            FaultEvidence {
                actor: 1001,
                seq: 42,
                root_hash1: 111_111,
                root_hash2: 222_222,
            },
            1_700_000_001,
        )
        .expect("sign fault");
        let rot = KeyRotationRecord::sign_by_retiring(
            &kp_dev,
            1,
            kp_dev_new.public_key_bytes(),
            1_700_000_002,
        )
        .expect("sign rot")
        .with_root_countersig(&kp_root)
        .expect("root countersig");
        let root_fault = SignedRootFaultEvidence::sign(
            &kp_root,
            RootFaultEvidence {
                epoch: 3,
                manifest_hash1: 0xAA_BB_CC,
                manifest_hash2: 0xDD_EE_FF,
                root_did: 1,
            },
            true,
            1_700_000_003,
        )
        .expect("sign root fault");
        let veto = SignedRecoveryVeto::sign(
            &kp_root,
            RecoveryVetoBody {
                root_did: 1,
                epoch: 2,
                target_manifest_cid,
                veto_checkpoint_epoch: 115,
            },
        )
        .expect("sign recovery veto");

        let deltas = [
            GossipDelta::RevocationNotice(rev),
            GossipDelta::FaultEvidenceNotice(fault),
            GossipDelta::KeyRotation(rot),
            GossipDelta::RootFaultEvidenceNotice(root_fault),
            GossipDelta::RecoveryVetoNotice(veto),
        ];

        for (idx, delta) in deltas.iter().enumerate() {
            let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
            nonce[0] = (idx as u8) + 1;
            let env = BlindedGossipEnvelope::seal(&key, nonce, delta).expect("seal delta");
            let wire = env.to_bytes();
            assert_eq!(wire.len(), BLINDED_GOSSIP_WIRE_BYTES);
            assert_eq!(wire.len(), 256);

            // Passive observer must not see cleartext target CID, manifest CID, or pubkey bytes.
            assert!(
                !wire.windows(32).any(|w| w == target_cid.as_bytes()),
                "wire envelope must not contain cleartext target_cid"
            );
            assert!(
                !wire
                    .windows(32)
                    .any(|w| w == target_manifest_cid.as_bytes()),
                "wire envelope must not contain cleartext target_manifest_cid"
            );
            assert!(
                !wire.windows(32).any(|w| w == kp_dev_new.public_key_bytes()),
                "wire envelope must not contain cleartext rotated pubkey"
            );

            // Roundtrip under valid key succeeds.
            let opened = BlindedGossipEnvelope::open(&key, &wire).expect("open valid");
            assert_eq!(&opened, delta);

            // Wrong key rejected.
            assert!(matches!(
                BlindedGossipEnvelope::open(&wrong_key, &wire),
                Err(GossipError::AuthenticationFailed)
            ));

            // Single-bit tamper in ciphertext or tag rejected.
            let mut tampered = wire;
            tampered[100] ^= 0x01;
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, &tampered),
                Err(GossipError::AuthenticationFailed)
            ));
            let mut tampered_tag = wire;
            tampered_tag[255] ^= 0x80;
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, &tampered_tag),
                Err(GossipError::AuthenticationFailed)
            ));
        }
    }

    #[test]
    fn gossip_key_ring_overlap_decrypts_pre_rotation_only_and_expires_bounded() {
        let key_e0 = blake3::derive_key("test/gossip-key", b"epoch-0");
        let key_e1 = blake3::derive_key("test/gossip-key", b"epoch-1");
        let key_e2 = blake3::derive_key("test/gossip-key", b"epoch-2");
        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 3));

        let rev = SignedRevocation::sign(
            &kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(55),
                issuer: 1,
                timestamp: 100,
            },
        )
        .expect("sign rev");
        let env_e0 = BlindedGossipEnvelope::seal(
            &key_e0,
            [1u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RevocationNotice(rev),
        )
        .expect("seal e0")
        .to_bytes();

        let post_rot_fault = SignedRootFaultEvidence::sign(
            &kp_root,
            RootFaultEvidence {
                epoch: 1,
                manifest_hash1: 11,
                manifest_hash2: 22,
                root_did: 1,
            },
            true,
            101,
        )
        .expect("sign post-rot fault");
        let env_e0_claiming_e1 = BlindedGossipEnvelope::seal(
            &key_e0,
            [2u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RootFaultEvidenceNotice(post_rot_fault),
        )
        .expect("seal e0 claiming e1")
        .to_bytes();

        let mut ring = GossipKeyRing::with_overlap_window(0, key_e0, 2);
        ring.rotate(1, key_e1, 10);
        assert_eq!(ring.active_epoch(), 1);
        assert_eq!(ring.overlap_keys().len(), 1);

        // During overlap (checkpoint 10..=12), pre-rotation revocation envelope decrypts cleanly.
        let (opened, matched_ep, used_overlap) = ring.open_envelope(&env_e0, 12).expect("overlap");
        assert_eq!(matched_ep, 0);
        assert!(used_overlap);
        assert_eq!(opened, GossipDelta::RevocationNotice(rev));

        // Pre-rotation overlap key MUST NOT decrypt a root delta claiming post-rotation epoch 1.
        assert!(matches!(
            ring.open_envelope(&env_e0_claiming_e1, 12),
            Err(GossipError::PreRotationOverlapViolation {
                delta_epoch: 1,
                active_epoch: 1
            })
        ));

        // After overlap expires (checkpoint 13 > 12), epoch-0 key is rejected fail-closed.
        assert!(matches!(
            ring.open_envelope(&env_e0, 13),
            Err(GossipError::AuthenticationFailed)
        ));

        // Rotating again (epoch 1 -> 2) evicts epoch-0 from the bounded ring immediately.
        ring.rotate(2, key_e2, 11);
        assert_eq!(ring.overlap_keys().len(), 1);
        assert_eq!(ring.overlap_keys()[0].root_epoch, 1);
        assert!(matches!(
            ring.open_envelope(&env_e0, 11),
            Err(GossipError::AuthenticationFailed)
        ));
    }
}
