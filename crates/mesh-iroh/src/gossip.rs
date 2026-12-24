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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::{Gossip, TopicId};
use mesh_codec::envelope::{
    BlindedEnvelopeFrame, EnvelopeCodecError, epoch_aad_bytes, open_with_primitives,
    seal_with_primitives,
};
use mesh_codec::gossip_codec::{CompactGossipDelta, GossipCodecError};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, FaultEvidence, Hash, KeyRegistry, NodeState,
    RecoveryVetoBody, RevocationBody, RootFaultEvidence, SignedRecoveryVeto, SignedRevocation,
    Timestamp, WireError, blake3_cid, from_dag_cbor, merge_equivocators, merge_revocations,
    to_dag_cbor, verify_ed25519,
};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::cache::CidCache;
use crate::enrollment::RootTrustManifest;
use crate::pq_transport::is_pq_kem_negotiated;
use crate::root_recovery::{RootTrustLedger, apply_recovery_veto, ingest_root_manifest};
use crate::rotation::{KeyRotationLedger, KeyRotationRecord, RotationOutcome, apply_key_rotation};
use crate::wire::MAX_FRAME_BYTES;

pub use mesh_codec::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
    BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_TAG_BYTES, BLINDED_GOSSIP_VERSION,
    BLINDED_GOSSIP_WIRE_BYTES,
};
pub use mesh_codec::gossip_codec::{
    CID_ANNOUNCE_KIND_FAULT, CID_ANNOUNCE_KIND_KEY_ROTATION, CID_ANNOUNCE_KIND_RECOVERY_VETO,
    CID_ANNOUNCE_KIND_REVOCATION, CID_ANNOUNCE_KIND_ROOT_FAULT, CID_ANNOUNCE_KIND_ROOT_MANIFEST,
    DELTA_TAG_CID_ANNOUNCE,
};

/// ALPN identifier for bounded on-demand QUIC fetch of `0x06 CidAnnounce` PQ artifacts.
pub const DAEMON_ARTIFACT_ALPN: &[u8] = b"daemon-mesh/artifact/1";

/// Strict upper bound (32 KiB) on any single artifact fetched over `DAEMON_ARTIFACT_ALPN`.
pub const MAX_ARTIFACT_BYTES: usize = 32_768;

/// Strict upper bound on retained out-of-band artifacts in a node's `ArtifactStore`.
pub const MAX_ARTIFACT_STORE_ENTRIES: usize = 256;

/// Domain separation prefix for content-addressing raw CBOR artifacts announced via `0x06 CidAnnounce`.
pub const DOMAIN_ARTIFACT_BLOB: &[u8] = b"daemon-mesh/v1/artifact-blob";

const ARTIFACT_STATUS_OK: u8 = 0x00;
const ARTIFACT_STATUS_NOT_FOUND: u8 = 0x01;
const ARTIFACT_REQ_BYTES: usize = 1 + 32;
const ARTIFACT_RESP_HEADER_BYTES: usize = 1 + 4;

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

/// Strict upper bound on retained previous `mesh_gossip_key`s in `GossipKeyRing`
/// (active key + at most 1 previous overlap key).
pub const MAX_GOSSIP_OVERLAP_KEYS: usize = 1;

/// Default checkpoint-epoch overlap window for decrypting pre-rotation gossip envelopes.
pub const DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS: u64 = 2;

/// Derive the deterministic 32-byte `TopicId` for a mesh rooted at `root_did_bytes`:
/// `blake3::hash(b"daemon-mesh-revocations/v1" || root_did_bytes)`.
#[must_use]
pub fn revocation_topic_id(root_did_bytes: &[u8]) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REVOCATION_TOPIC_DOMAIN);
    hasher.update(root_did_bytes);
    TopicId::from_bytes(*hasher.finalize().as_bytes())
}

/// Errors emitted by `mesh-iroh` gossip subscription, envelope crypto, artifact fetch, or broadcast operations.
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
    TrivialFaultEvidence(Hash),
    #[error(
        "blinded gossip envelope length {len} does not match fixed {BLINDED_GOSSIP_WIRE_BYTES} B"
    )]
    InvalidEnvelopeLength { len: usize },
    #[error("unsupported blinded gossip envelope version 0x{0:02x}")]
    UnsupportedEnvelopeVersion(u8),
    #[error(
        "blinded gossip envelope MAC authentication failed (wrong key, epoch AAD, or tampered frame)"
    )]
    AuthenticationFailed,
    #[error(
        "previous overlap key may only decrypt pre-rotation envelopes (delta epoch {delta_epoch} >= active epoch {active_epoch})"
    )]
    PreRotationOverlapViolation { delta_epoch: u64, active_epoch: u64 },
    #[error("malformed blinded gossip plaintext: {0}")]
    MalformedPlaintext(String),
    #[error("bounded QUIC artifact fetch failed: {0}")]
    ArtifactFetch(String),
}

impl From<EnvelopeCodecError> for GossipError {
    fn from(err: EnvelopeCodecError) -> Self {
        match err {
            EnvelopeCodecError::InvalidEnvelopeLength { len } => {
                Self::InvalidEnvelopeLength { len }
            }
            EnvelopeCodecError::UnsupportedVersion(v) => Self::UnsupportedEnvelopeVersion(v),
            EnvelopeCodecError::PlaintextTooLarge { len } => Self::PayloadTooLarge {
                size: len,
                limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
            },
            EnvelopeCodecError::AuthenticationFailed => Self::AuthenticationFailed,
            other => Self::MalformedPlaintext(other.to_string()),
        }
    }
}

impl From<GossipCodecError> for GossipError {
    fn from(err: GossipCodecError) -> Self {
        match err {
            GossipCodecError::PayloadTooLarge { size, limit } => {
                Self::PayloadTooLarge { size, limit }
            }
            other => Self::MalformedPlaintext(other.to_string()),
        }
    }
}

/// Deterministic, bounded store for out-of-band CBOR artifacts announced via `0x06 CidAnnounce`
/// and fetched over `DAEMON_ARTIFACT_ALPN` (`BTreeMap` only, zero `HashMap`).
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    entries: BTreeMap<Cid, Vec<u8>>,
    insertion_order: Vec<Cid>,
    max_entries: usize,
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ArtifactStore {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            insertion_order: Vec::new(),
            max_entries: MAX_ARTIFACT_STORE_ENTRIES,
        }
    }

    /// Compute the canonical domain-separated BLAKE3 CID of a raw CBOR artifact blob.
    #[must_use]
    pub fn compute_cid(raw: &[u8]) -> Cid {
        blake3_cid(DOMAIN_ARTIFACT_BLOB, raw)
    }

    /// Insert `raw` after verifying non-empty size `<= MAX_ARTIFACT_BYTES` and
    /// `blake3_cid(DOMAIN_ARTIFACT_BLOB, &raw) == cid`.
    pub fn insert_verified(&mut self, cid: Cid, raw: Vec<u8>) -> Result<(), GossipError> {
        if raw.is_empty() || raw.len() > MAX_ARTIFACT_BYTES {
            return Err(GossipError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_ARTIFACT_BYTES,
            });
        }
        let computed = Self::compute_cid(&raw);
        if computed != cid {
            return Err(GossipError::ArtifactFetch(
                "artifact BLAKE3 CID mismatch".to_owned(),
            ));
        }
        if self.entries.contains_key(&cid) {
            return Ok(());
        }
        if self.entries.len() >= self.max_entries
            && let Some(oldest) = self.insertion_order.first().copied()
        {
            self.insertion_order.remove(0);
            self.entries.remove(&oldest);
        }
        self.entries.insert(cid, raw);
        self.insertion_order.push(cid);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, cid: &Cid) -> Option<&[u8]> {
        self.entries.get(cid).map(Vec::as_slice)
    }

    #[must_use]
    pub fn contains(&self, cid: &Cid) -> bool {
        self.entries.contains_key(cid)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bounded QUIC `ProtocolHandler` serving verified `0x06 CidAnnounce` artifacts over `DAEMON_ARTIFACT_ALPN`.
#[derive(Debug, Clone)]
pub struct ArtifactFetchHandler {
    store: Arc<RwLock<ArtifactStore>>,
    require_pq_kem: bool,
}

impl ArtifactFetchHandler {
    #[must_use]
    pub const fn new(store: Arc<RwLock<ArtifactStore>>, require_pq_kem: bool) -> Self {
        Self {
            store,
            require_pq_kem,
        }
    }
}

impl ProtocolHandler for ArtifactFetchHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if self.require_pq_kem && !is_pq_kem_negotiated(&conn) {
            conn.close(403u32.into(), b"pq-kem-required");
            return Ok(());
        }
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut req = [0u8; ARTIFACT_REQ_BYTES];
        if recv.read_exact(&mut req).await.is_err() {
            let _ = send.finish();
            return Ok(());
        }
        let _kind = req[0];
        let mut cid_bytes = [0u8; 32];
        cid_bytes.copy_from_slice(&req[1..]);
        let cid = Cid(cid_bytes);

        let maybe_blob = self
            .store
            .read()
            .ok()
            .and_then(|s| s.get(&cid).map(<[u8]>::to_vec));

        match maybe_blob {
            Some(blob) if !blob.is_empty() && blob.len() <= MAX_ARTIFACT_BYTES => {
                let mut hdr = [0u8; ARTIFACT_RESP_HEADER_BYTES];
                hdr[0] = ARTIFACT_STATUS_OK;
                hdr[1..].copy_from_slice(&(blob.len() as u32).to_be_bytes());
                let _ = send.write_all(&hdr).await;
                let _ = send.write_all(&blob).await;
            }
            _ => {
                let hdr = [ARTIFACT_STATUS_NOT_FOUND, 0, 0, 0, 0];
                let _ = send.write_all(&hdr).await;
            }
        }
        let _ = send.finish();
        let _ = timeout(Duration::from_secs(2), conn.closed()).await;
        Ok(())
    }
}

/// Fetch a bounded out-of-band artifact from `peer` over `DAEMON_ARTIFACT_ALPN`, strictly
/// enforcing `MAX_ARTIFACT_BYTES`, exact `expected_byte_len`, and `blake3_cid(DOMAIN_ARTIFACT_BLOB, raw) == cid`
/// BEFORE returning any bytes for CBOR decoding.
pub async fn fetch_artifact_over_quic(
    endpoint: &Endpoint,
    peer: EndpointAddr,
    kind: u8,
    cid: Cid,
    expected_byte_len: u32,
    fetch_timeout: Duration,
) -> Result<Vec<u8>, GossipError> {
    if expected_byte_len == 0 || (expected_byte_len as usize) > MAX_ARTIFACT_BYTES {
        return Err(GossipError::PayloadTooLarge {
            size: expected_byte_len as usize,
            limit: MAX_ARTIFACT_BYTES,
        });
    }
    timeout(fetch_timeout, async move {
        let conn = endpoint
            .connect(peer, DAEMON_ARTIFACT_ALPN)
            .await
            .map_err(|e| GossipError::ArtifactFetch(format!("connect failed: {e:#}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| GossipError::ArtifactFetch(format!("open_bi failed: {e:#}")))?;

        let mut req = [0u8; ARTIFACT_REQ_BYTES];
        req[0] = kind;
        req[1..].copy_from_slice(&cid.0);
        send.write_all(&req)
            .await
            .map_err(|e| GossipError::ArtifactFetch(format!("write req failed: {e}")))?;
        let _ = send.finish();

        let mut hdr = [0u8; ARTIFACT_RESP_HEADER_BYTES];
        recv.read_exact(&mut hdr)
            .await
            .map_err(|e| GossipError::ArtifactFetch(format!("read header failed: {e}")))?;

        if hdr[0] != ARTIFACT_STATUS_OK {
            conn.close(0u32.into(), b"not-found");
            return Err(GossipError::ArtifactFetch(format!(
                "peer returned artifact status 0x{:02x}",
                hdr[0]
            )));
        }
        let declared_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        if declared_len != expected_byte_len || (declared_len as usize) > MAX_ARTIFACT_BYTES {
            conn.close(0u32.into(), b"length-mismatch");
            return Err(GossipError::ArtifactFetch(format!(
                "artifact length mismatch: declared {declared_len}, announced {expected_byte_len}"
            )));
        }

        let mut buf = vec![0u8; declared_len as usize];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| GossipError::ArtifactFetch(format!("read payload failed: {e}")))?;
        conn.close(0u32.into(), b"done");

        let computed = ArtifactStore::compute_cid(&buf);
        if computed != cid {
            return Err(GossipError::ArtifactFetch(
                "fetched artifact failed BLAKE3 CID verification".to_owned(),
            ));
        }
        Ok(buf)
    })
    .await
    .map_err(|_| GossipError::ArtifactFetch("artifact fetch timed out".to_owned()))?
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
/// Outgoing envelopes are ALWAYS sealed under `(active_epoch, active_key)` with `active_epoch`
/// bound as Associated Data inside the keyed BLAKE3-MAC. Incoming envelopes try
/// `(active_epoch, active_key)` first, then any non-expired previous `(root_epoch, key)` entry
/// in `overlap_keys` (bounded to `MAX_GOSSIP_OVERLAP_KEYS`) strictly for pre-rotation deltas.
/// Once expired or evicted by a subsequent rotation, retired keys fail authentication fail-closed.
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

    /// Rotate to `(new_epoch, new_key)`, moving the previous `(active_epoch, active_key)` into
    /// the bounded overlap ring valid through `current_checkpoint_epoch + overlap_window_epochs`
    /// whenever either the key or the epoch advances.
    pub fn rotate(&mut self, new_epoch: u64, new_key: [u8; 32], current_checkpoint_epoch: u64) {
        if new_key != self.active_key || new_epoch != self.active_epoch {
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

    /// Authenticate and decrypt `raw` using `(active_epoch, active_key)` or a non-expired
    /// pre-rotation `(entry.root_epoch, entry.key)` overlap entry.
    /// Returns `(delta, matched_root_epoch, used_overlap_key)`.
    pub fn open_envelope(
        &self,
        raw: &[u8],
        current_checkpoint_epoch: u64,
    ) -> Result<(GossipDelta, u64, bool), GossipError> {
        // 1. Try current active key with active_epoch AAD first.
        match BlindedGossipEnvelope::open(&self.active_key, self.active_epoch, raw) {
            Ok(delta) => return Ok((delta, self.active_epoch, false)),
            Err(GossipError::AuthenticationFailed) => {}
            Err(other) => return Err(other),
        }

        // 2. Try non-expired pre-rotation entries in the bounded overlap ring.
        for entry in &self.overlap_keys {
            if entry.root_epoch >= self.active_epoch
                || current_checkpoint_epoch > entry.valid_until_checkpoint_epoch
            {
                continue;
            }
            match BlindedGossipEnvelope::open(&entry.key, entry.root_epoch, raw) {
                Ok(delta) => {
                    // Enforce strict pre-rotation scope: a previous overlap key MUST NOT carry
                    // root-scoped CidAnnounce notices omitting `root_epoch`, nor root deltas
                    // claiming an epoch above its own sealed epoch or >= active_epoch.
                    if let GossipDelta::CidAnnounce {
                        kind,
                        root_epoch: None,
                        ..
                    } = &delta
                        && is_root_scoped_cid_announce_kind(*kind)
                    {
                        return Err(GossipError::PreRotationOverlapViolation {
                            delta_epoch: self.active_epoch,
                            active_epoch: self.active_epoch,
                        });
                    }
                    if let Some(delta_epoch) = delta.root_epoch_tag()
                        && (delta_epoch > entry.root_epoch || delta_epoch >= self.active_epoch)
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

/// Returns `true` iff `kind` identifies a root-scoped `0x06 CidAnnounce` artifact
/// (`RootFault`, `RecoveryVeto`, or `RootManifest`) subject to strict pre-rotation overlap bounds.
#[must_use]
const fn is_root_scoped_cid_announce_kind(kind: u8) -> bool {
    matches!(
        kind,
        CID_ANNOUNCE_KIND_ROOT_FAULT
            | CID_ANNOUNCE_KIND_RECOVERY_VETO
            | CID_ANNOUNCE_KIND_ROOT_MANIFEST
    )
}

/// Enforce announced-vs-inner root epoch consistency and pre-rotation overlap bounds
/// on a fetched root-scoped `0x06 CidAnnounce` artifact before applying or caching it.
fn validate_cid_announce_root_epoch(
    announced_root_epoch: Option<u64>,
    actual_epoch: u64,
    used_overlap: bool,
    matched_epoch: u64,
    active_epoch: u64,
) -> Result<(), GossipError> {
    if used_overlap && (actual_epoch > matched_epoch || actual_epoch >= active_epoch) {
        return Err(GossipError::PreRotationOverlapViolation {
            delta_epoch: actual_epoch,
            active_epoch,
        });
    }
    if let Some(ep) = announced_root_epoch
        && ep != actual_epoch
    {
        return Err(GossipError::ArtifactFetch(format!(
            "CidAnnounce root_epoch mismatch: announced {ep}, fetched artifact carries {actual_epoch}"
        )));
    }
    Ok(())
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
    /// Compact `0x06` CID announcement for out-of-band PQ artifacts fetched over `DAEMON_ARTIFACT_ALPN`.
    CidAnnounce {
        kind: u8,
        root_epoch: Option<u64>,
        cid: Cid,
        byte_len: u32,
    },
}

impl GossipDelta {
    /// Return the root epoch tag carried by root-level deltas (if any) for pre-rotation overlap enforcement.
    #[must_use]
    pub const fn root_epoch_tag(&self) -> Option<u64> {
        match self {
            Self::RootFaultEvidenceNotice(rf) => Some(rf.body.evidence.epoch),
            Self::RecoveryVetoNotice(veto) => Some(veto.body.epoch),
            Self::CidAnnounce { root_epoch, .. } => *root_epoch,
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

    /// Convert this `GossipDelta` into its canonical zero-dependency `CompactGossipDelta` wire form.
    #[must_use]
    pub fn to_compact_wire(&self) -> CompactGossipDelta {
        match self {
            Self::RevocationNotice(rev) => CompactGossipDelta::Revocation {
                cid: rev.cid.0,
                target_cid: rev.body.target_cid.map(|c| c.0),
                target_did: rev.body.target_did,
                issuer: rev.body.issuer,
                timestamp: rev.body.timestamp,
                signature: rev.signature,
            },
            Self::FaultEvidenceNotice(fault) => CompactGossipDelta::Fault {
                cid: fault.cid.0,
                reporter: fault.body.reporter,
                actor: fault.body.evidence.actor,
                seq: fault.body.evidence.seq,
                root_hash1: *fault.body.evidence.root_hash1.as_bytes(),
                root_hash2: *fault.body.evidence.root_hash2.as_bytes(),
                timestamp: fault.body.timestamp,
                signature: fault.signature.0,
            },
            Self::KeyRotation(rec) => CompactGossipDelta::KeyRotation {
                did: rec.did,
                seq: rec.seq,
                old_pubkey: rec.old_pubkey,
                new_pubkey: rec.new_pubkey,
                timestamp: rec.timestamp,
                sig_by_retiring: rec.sig_by_retiring,
                sig_by_root: rec.sig_by_root,
            },
            Self::RootFaultEvidenceNotice(rf) => CompactGossipDelta::RootFault {
                cid: rf.cid.0,
                is_equivocation: rf.body.is_equivocation,
                reporter: rf.body.reporter,
                epoch: rf.body.evidence.epoch,
                manifest_hash1: *rf.body.evidence.manifest_hash1.as_bytes(),
                manifest_hash2: *rf.body.evidence.manifest_hash2.as_bytes(),
                root_did: rf.body.evidence.root_did,
                timestamp: rf.body.timestamp,
                signature: rf.signature.0,
            },
            Self::RecoveryVetoNotice(veto) => CompactGossipDelta::RecoveryVeto {
                cid: veto.cid.0,
                root_did: veto.body.root_did,
                epoch: veto.body.epoch,
                target_manifest_cid: veto.body.target_manifest_cid.0,
                veto_checkpoint_epoch: veto.body.veto_checkpoint_epoch,
                signature: veto.signature,
            },
            Self::CidAnnounce {
                kind,
                root_epoch,
                cid,
                byte_len,
            } => CompactGossipDelta::CidAnnounce {
                kind: *kind,
                root_epoch: *root_epoch,
                cid: cid.0,
                byte_len: *byte_len,
            },
        }
    }

    /// Reconstruct a `GossipDelta` from its canonical `CompactGossipDelta` wire form.
    #[must_use]
    pub fn from_compact_wire(wire: CompactGossipDelta) -> Self {
        match wire {
            CompactGossipDelta::Revocation {
                cid,
                target_cid,
                target_did,
                issuer,
                timestamp,
                signature,
            } => Self::RevocationNotice(SignedRevocation {
                cid: Cid(cid),
                body: RevocationBody {
                    target_cid: target_cid.map(Cid),
                    target_did,
                    issuer,
                    timestamp,
                },
                signature,
                pq_signature: None,
            }),
            CompactGossipDelta::Fault {
                cid,
                reporter,
                actor,
                seq,
                root_hash1,
                root_hash2,
                timestamp,
                signature,
            } => Self::FaultEvidenceNotice(SignedFaultEvidence {
                cid: Cid(cid),
                body: FaultEvidenceBody {
                    reporter,
                    evidence: FaultEvidence {
                        actor,
                        seq,
                        root_hash1: Hash(root_hash1),
                        root_hash2: Hash(root_hash2),
                    },
                    timestamp,
                },
                signature: serde_bytes_64::SigBytes(signature),
            }),
            CompactGossipDelta::KeyRotation {
                did,
                seq,
                old_pubkey,
                new_pubkey,
                timestamp,
                sig_by_retiring,
                sig_by_root,
            } => Self::KeyRotation(KeyRotationRecord {
                did,
                seq,
                old_pubkey,
                new_pubkey,
                timestamp,
                sig_by_retiring,
                sig_by_root,
            }),
            CompactGossipDelta::RootFault {
                cid,
                is_equivocation,
                reporter,
                epoch,
                manifest_hash1,
                manifest_hash2,
                root_did,
                timestamp,
                signature,
            } => Self::RootFaultEvidenceNotice(SignedRootFaultEvidence {
                cid: Cid(cid),
                body: RootFaultEvidenceBody {
                    reporter,
                    evidence: RootFaultEvidence {
                        epoch,
                        manifest_hash1: Hash(manifest_hash1),
                        manifest_hash2: Hash(manifest_hash2),
                        root_did,
                    },
                    is_equivocation,
                    timestamp,
                },
                signature: serde_bytes_64::SigBytes(signature),
            }),
            CompactGossipDelta::RecoveryVeto {
                cid,
                root_did,
                epoch,
                target_manifest_cid,
                veto_checkpoint_epoch,
                signature,
            } => Self::RecoveryVetoNotice(SignedRecoveryVeto {
                cid: Cid(cid),
                body: RecoveryVetoBody {
                    root_did,
                    epoch,
                    target_manifest_cid: Cid(target_manifest_cid),
                    veto_checkpoint_epoch,
                },
                signature,
                pq_signature: None,
            }),
            CompactGossipDelta::CidAnnounce {
                kind,
                root_epoch,
                cid,
                byte_len,
            } => Self::CidAnnounce {
                kind,
                root_epoch,
                cid: Cid(cid),
                byte_len,
            },
        }
    }

    /// Compact canonical binary encoding tailored to fit inside the 214 B plaintext budget
    /// of a fixed 256-byte `BlindedGossipEnvelope` (delegated to `mesh_codec::gossip_codec`).
    pub fn encode_compact(&self) -> Result<Vec<u8>, GossipError> {
        self.to_compact_wire().encode_compact().map_err(Into::into)
    }

    /// Decode a canonical compact binary `GossipDelta` via `mesh_codec::gossip_codec`,
    /// rejecting non-canonical LEB128, all-zero retiring signatures with flag `0x01`, and trailing bytes.
    pub fn decode_compact(bytes: &[u8]) -> Result<Self, GossipError> {
        let wire = CompactGossipDelta::decode_compact(bytes)?;
        Ok(Self::from_compact_wire(wire))
    }
}

/// Fixed-size **256-byte** authenticated encrypted gossip envelope:
/// `[version: 1 B][nonce: 24 B][padded_ciphertext: 215 B][mac_tag: 16 B]`.
///
/// Uses `blake3::derive_key` for domain-separated encryption and MAC subkeys,
/// keyed BLAKE3 XOF stream encryption, and Encrypt-then-MAC with keyed BLAKE3-MAC
/// binding `sealed_root_epoch` as 8-byte little-endian Associated Data (0 extra wire bytes).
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
        sealed_root_epoch: u64,
        ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(mac_key);
        hasher.update(&[version]);
        hasher.update(nonce);
        hasher.update(&epoch_aad_bytes(sealed_root_epoch));
        hasher.update(ciphertext);
        let digest = hasher.finalize();
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_TAG_BYTES]);
        tag
    }

    /// Seal `delta` into a fixed-size 256-byte authenticated encrypted envelope under
    /// `mesh_gossip_key`, cryptographically binding `sealed_root_epoch` as MAC Associated Data.
    pub fn seal(
        mesh_gossip_key: &[u8; 32],
        sealed_root_epoch: u64,
        nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
        delta: &GossipDelta,
    ) -> Result<Self, GossipError> {
        let plain = delta.encode_compact()?;
        let (enc_key, mac_key) = Self::derive_subkeys(mesh_gossip_key);
        let frame = seal_with_primitives(
            nonce,
            sealed_root_epoch,
            &plain,
            |version, nonce| Self::keystream(&enc_key, version, nonce),
            |version, nonce, aad, ciphertext| {
                debug_assert_eq!(aad, &epoch_aad_bytes(sealed_root_epoch));
                Self::compute_mac(&mac_key, version, nonce, sealed_root_epoch, ciphertext)
            },
        )?;
        Ok(Self {
            version: frame.version,
            nonce: frame.nonce,
            ciphertext: frame.ciphertext,
            tag: frame.tag,
        })
    }

    /// Serialize to exact 256-byte on-wire representation via `mesh_codec::envelope`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BLINDED_GOSSIP_WIRE_BYTES] {
        BlindedEnvelopeFrame {
            version: self.version,
            nonce: self.nonce,
            ciphertext: self.ciphertext,
            tag: self.tag,
        }
        .to_bytes()
    }

    /// Parse a raw 256-byte wire buffer into structural fields without authenticating.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, GossipError> {
        let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
        Ok(Self {
            version: frame.version,
            nonce: frame.nonce,
            ciphertext: frame.ciphertext,
            tag: frame.tag,
        })
    }

    /// Verify the 16-byte keyed BLAKE3-MAC (binding `expected_root_epoch` as AAD) in constant
    /// time, decrypt the 215-byte padded block, validate canonical zero padding, and decode
    /// the inner `GossipDelta`.
    pub fn open(
        mesh_gossip_key: &[u8; 32],
        expected_root_epoch: u64,
        raw: &[u8],
    ) -> Result<GossipDelta, GossipError> {
        let (enc_key, mac_key) = Self::derive_subkeys(mesh_gossip_key);
        let plain = open_with_primitives(
            raw,
            expected_root_epoch,
            |version, nonce| Self::keystream(&enc_key, version, nonce),
            |version, nonce, aad, ciphertext| {
                debug_assert_eq!(aad, &epoch_aad_bytes(expected_root_epoch));
                Self::compute_mac(&mac_key, version, nonce, expected_root_epoch, ciphertext)
            },
        )?;
        GossipDelta::decode_compact(&plain)
    }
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
    pub applied_cid_announces: u64,
    pub overlap_key_decryptions: u64,
    pub rejected_invalid_messages: u64,
    pub neighbor_up_events: u64,
    pub last_applied_unix_ms: Option<u64>,
}

/// Active gossip topic handle bound to a node's shared `NodeState`, `KeyRegistry`,
/// `RootTrustLedger`, `ArtifactStore`, and bounded `GossipKeyRing`.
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
    /// signature-verifying CRDT merge, key-rotation, root-recovery, and `0x06 CidAnnounce`
    /// on-demand QUIC artifact fetch background task.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_and_spawn(
        gossip: Gossip,
        endpoint: Endpoint,
        topic_id: TopicId,
        bootstrap: Vec<EndpointId>,
        local_endpoint_id: EndpointId,
        key_ring: Arc<RwLock<GossipKeyRing>>,
        state: Arc<RwLock<NodeState>>,
        registry: Arc<RwLock<KeyRegistry>>,
        rotation_ledger: Arc<RwLock<KeyRotationLedger>>,
        root_ledger: Arc<RwLock<RootTrustLedger>>,
        cache: Arc<RwLock<CidCache>>,
        revoked_full_cids: Arc<RwLock<BTreeSet<Cid>>>,
        artifact_store: Arc<RwLock<ArtifactStore>>,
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

                        let active_epoch = key_ring_snap.active_epoch();
                        let (delta, matched_epoch, used_overlap) = match key_ring_snap
                            .open_envelope(&msg.content, current_cp)
                        {
                            Ok((d, matched_epoch, overlap)) => (d, matched_epoch, overlap),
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

                        // Step 2 & 3: Verify signature (Ed25519 or agile PQ) and apply CRDT / rotation / root update.
                        enum AppliedKind {
                            Revocation,
                            Fault,
                            Rotation,
                            RotationEquivocation,
                            RootFault,
                            RecoveryVeto,
                            CidAnnounceRevocation,
                            CidAnnounceOther,
                            Duplicate,
                        }

                        let outcome: Result<AppliedKind, String> = match delta {
                            GossipDelta::RevocationNotice(rev) => {
                                let reg_snapshot = match registry.read() {
                                    Ok(r) => r.clone(),
                                    Err(_) => continue,
                                };
                                match rev.verify_agile_with_registry(&reg_snapshot) {
                                    Ok(()) => {
                                        if let Some(full_cid) = rev.body.target_cid {
                                            if let Ok(mut full_set) = revoked_full_cids.write() {
                                                full_set.insert(full_cid);
                                            } else {
                                                return;
                                            }
                                        }
                                        let cids: Vec<Hash> = rev
                                            .body
                                            .target_cid
                                            .into_iter()
                                            .map(Hash::from)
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
                            GossipDelta::CidAnnounce {
                                kind,
                                root_epoch: announced_root_epoch,
                                cid,
                                byte_len,
                            } => {
                                let already_have =
                                    artifact_store.read().ok().is_some_and(|s| s.contains(&cid));
                                if already_have {
                                    Ok(AppliedKind::Duplicate)
                                } else {
                                    match fetch_artifact_over_quic(
                                        &endpoint,
                                        EndpointAddr::from(msg.delivered_from),
                                        kind,
                                        cid,
                                        byte_len,
                                        Duration::from_secs(3),
                                    )
                                    .await
                                    {
                                        Ok(raw) => {
                                            let reg_snapshot = match registry.read() {
                                                Ok(r) => r.clone(),
                                                Err(_) => continue,
                                            };
                                            let apply_res: Result<AppliedKind, String> = match kind
                                            {
                                                CID_ANNOUNCE_KIND_REVOCATION => {
                                                    match from_dag_cbor::<SignedRevocation>(&raw) {
                                                        Ok(rev) => match rev
                                                            .verify_agile_with_registry(
                                                                &reg_snapshot,
                                                            ) {
                                                            Ok(()) => {
                                                                if let Some(full_cid) =
                                                                    rev.body.target_cid
                                                                {
                                                                    if let Ok(mut full_set) =
                                                                        revoked_full_cids.write()
                                                                    {
                                                                        full_set.insert(full_cid);
                                                                    } else {
                                                                        return;
                                                                    }
                                                                }
                                                                let cids: Vec<Hash> = rev
                                                                    .body
                                                                    .target_cid
                                                                    .into_iter()
                                                                    .map(Hash::from)
                                                                    .collect();
                                                                let dids: Vec<Did> = rev
                                                                    .body
                                                                    .target_did
                                                                    .into_iter()
                                                                    .collect();
                                                                if let Ok(mut st) = state.write() {
                                                                    *st = merge_revocations(
                                                                        &st, &cids, &dids,
                                                                    );
                                                                    Ok(AppliedKind::CidAnnounceRevocation)
                                                                } else {
                                                                    Err("state-lock-poisoned"
                                                                        .to_owned())
                                                                }
                                                            }
                                                            Err(err) => Err(err.to_string()),
                                                        },
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                CID_ANNOUNCE_KIND_RECOVERY_VETO => {
                                                    match from_dag_cbor::<SignedRecoveryVeto>(&raw)
                                                    {
                                                        Ok(veto) => {
                                                            if let Err(err) =
                                                                validate_cid_announce_root_epoch(
                                                                    announced_root_epoch,
                                                                    veto.body.epoch,
                                                                    used_overlap,
                                                                    matched_epoch,
                                                                    active_epoch,
                                                                )
                                                            {
                                                                Err(err.to_string())
                                                            } else {
                                                                match apply_recovery_veto(
                                                                    &state,
                                                                    &root_ledger,
                                                                    &veto,
                                                                ) {
                                                                    Ok(_) => Ok(
                                                                        AppliedKind::CidAnnounceOther,
                                                                    ),
                                                                    Err(err) => {
                                                                        Err(err.to_string())
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                CID_ANNOUNCE_KIND_FAULT => {
                                                    match from_dag_cbor::<SignedFaultEvidence>(&raw)
                                                    {
                                                        Ok(fault) => match fault
                                                            .verify_with_registry(&reg_snapshot)
                                                        {
                                                            Ok(()) => {
                                                                if let Ok(mut st) = state.write() {
                                                                    *st = merge_equivocators(
                                                                        &st,
                                                                        &[fault
                                                                            .body
                                                                            .evidence
                                                                            .actor],
                                                                    );
                                                                    Ok(AppliedKind::CidAnnounceOther)
                                                                } else {
                                                                    Err("state-lock-poisoned"
                                                                        .to_owned())
                                                                }
                                                            }
                                                            Err(err) => Err(err.to_string()),
                                                        },
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                CID_ANNOUNCE_KIND_ROOT_FAULT => {
                                                    match from_dag_cbor::<SignedRootFaultEvidence>(
                                                        &raw,
                                                    ) {
                                                        Ok(rf) => {
                                                            if let Err(err) =
                                                                validate_cid_announce_root_epoch(
                                                                    announced_root_epoch,
                                                                    rf.body.evidence.epoch,
                                                                    used_overlap,
                                                                    matched_epoch,
                                                                    active_epoch,
                                                                )
                                                            {
                                                                Err(err.to_string())
                                                            } else {
                                                                match rf
                                                                    .verify_with_registry(
                                                                        &reg_snapshot,
                                                                    ) {
                                                                    Ok(()) => match (
                                                                        state.write(),
                                                                        root_ledger.write(),
                                                                    ) {
                                                                        (
                                                                            Ok(mut st),
                                                                            Ok(mut rl),
                                                                        ) => {
                                                                            if rf
                                                                                .body
                                                                                .is_equivocation
                                                                            {
                                                                                st.root_equivocated =
                                                                                    true;
                                                                            }
                                                                            rl.record_fault_evidence(
                                                                                rf.body.evidence,
                                                                            );
                                                                            Ok(AppliedKind::CidAnnounceOther)
                                                                        }
                                                                        _ => Err(
                                                                            "root-fault-lock-poisoned"
                                                                                .to_owned(),
                                                                        ),
                                                                    },
                                                                    Err(err) => {
                                                                        Err(err.to_string())
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                CID_ANNOUNCE_KIND_KEY_ROTATION => {
                                                    match from_dag_cbor::<KeyRotationRecord>(&raw) {
                                                        Ok(rec) => match apply_key_rotation(
                                                            &state,
                                                            &registry,
                                                            &rotation_ledger,
                                                            &cache,
                                                            &rec,
                                                        ) {
                                                            Ok(_) => {
                                                                Ok(AppliedKind::CidAnnounceOther)
                                                            }
                                                            Err(err) => Err(err.to_string()),
                                                        },
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                CID_ANNOUNCE_KIND_ROOT_MANIFEST => {
                                                    match from_dag_cbor::<RootTrustManifest>(&raw) {
                                                        Ok(manifest) => {
                                                            if let Err(err) =
                                                                validate_cid_announce_root_epoch(
                                                                    announced_root_epoch,
                                                                    manifest.root_epoch,
                                                                    used_overlap,
                                                                    matched_epoch,
                                                                    active_epoch,
                                                                )
                                                            {
                                                                Err(err.to_string())
                                                            } else {
                                                                match ingest_root_manifest(
                                                                    &state,
                                                                    &root_ledger,
                                                                    &manifest,
                                                                ) {
                                                                    Ok(_) => Ok(
                                                                        AppliedKind::CidAnnounceOther,
                                                                    ),
                                                                    Err(err) => {
                                                                        Err(err.to_string())
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                other => Err(format!(
                                                    "unsupported CidAnnounce kind {other}"
                                                )),
                                            };
                                            if apply_res.is_ok()
                                                && let Ok(mut store) = artifact_store.write()
                                            {
                                                let _ = store.insert_verified(cid, raw);
                                            }
                                            apply_res
                                        }
                                        Err(err) => Err(err.to_string()),
                                    }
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
                                        AppliedKind::CidAnnounceRevocation => {
                                            m.applied_cid_announces =
                                                m.applied_cid_announces.saturating_add(1);
                                            m.applied_revocations =
                                                m.applied_revocations.saturating_add(1);
                                        }
                                        AppliedKind::CidAnnounceOther => {
                                            m.applied_cid_announces =
                                                m.applied_cid_announces.saturating_add(1);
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

    /// Seal `delta` into an exact 256-byte `BlindedGossipEnvelope` using this node's active
    /// `(active_epoch, active_key)` read atomically under the key-ring lock.
    pub fn seal_delta(&self, delta: &GossipDelta) -> Result<BlindedGossipEnvelope, GossipError> {
        let (active_epoch, active_key) = {
            let kr = self.key_ring.read().expect("key_ring lock");
            (kr.active_epoch(), *kr.active_key())
        };
        let nonce = self.next_nonce();
        BlindedGossipEnvelope::seal(&active_key, active_epoch, nonce, delta)
    }

    /// Seal `delta` into an exact 256-byte `BlindedGossipEnvelope` using an explicit 32-byte key
    /// and explicit `sealed_root_epoch` AAD (e.g., to test pre-rotation overlap delivery or
    /// cross-epoch / wrong-key rejection).
    pub fn seal_delta_with_key(
        &self,
        key: &[u8; 32],
        sealed_root_epoch: u64,
        delta: &GossipDelta,
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let nonce = self.next_nonce();
        BlindedGossipEnvelope::seal(key, sealed_root_epoch, nonce, delta)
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

    /// Broadcast a compact `0x06 CidAnnounce` notice inside an exact 256-byte `BlindedGossipEnvelope`.
    pub async fn broadcast_cid_announce(
        &self,
        kind: u8,
        root_epoch: Option<u64>,
        cid: Cid,
        byte_len: u32,
    ) -> Result<(), GossipError> {
        let env = self.seal_delta(&GossipDelta::CidAnnounce {
            kind,
            root_epoch,
            cid,
            byte_len,
        })?;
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
    fn blinded_envelope_is_exact_256b_for_all_deltas_hides_cleartext_and_enforces_epoch_aad() {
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
                root_hash1: Hash::from_u64(111_111),
                root_hash2: Hash::from_u64(222_222),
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
                manifest_hash1: Hash::from_u64(0xAA_BB_CC),
                manifest_hash2: Hash::from_u64(0xDD_EE_FF),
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
        let cid_announce = GossipDelta::CidAnnounce {
            kind: CID_ANNOUNCE_KIND_REVOCATION,
            root_epoch: Some(4),
            cid: target_cid,
            byte_len: 2_650,
        };

        let deltas = [
            GossipDelta::RevocationNotice(rev),
            GossipDelta::FaultEvidenceNotice(fault),
            GossipDelta::KeyRotation(rot),
            GossipDelta::RootFaultEvidenceNotice(root_fault),
            GossipDelta::RecoveryVetoNotice(veto),
            cid_announce,
        ];

        for (idx, delta) in deltas.iter().enumerate() {
            let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
            nonce[0] = (idx as u8) + 1;
            let sealed_epoch = 4u64;
            let env =
                BlindedGossipEnvelope::seal(&key, sealed_epoch, nonce, delta).expect("seal delta");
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

            // Roundtrip under valid key + matching epoch AAD succeeds.
            let opened =
                BlindedGossipEnvelope::open(&key, sealed_epoch, &wire).expect("open valid");
            assert_eq!(&opened, delta);

            // Cross-epoch AAD mismatch rejected for ALL 6 delta variants (including untagged variants!).
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, sealed_epoch + 1, &wire),
                Err(GossipError::AuthenticationFailed)
            ));
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, sealed_epoch - 1, &wire),
                Err(GossipError::AuthenticationFailed)
            ));

            // Wrong key rejected.
            assert!(matches!(
                BlindedGossipEnvelope::open(&wrong_key, sealed_epoch, &wire),
                Err(GossipError::AuthenticationFailed)
            ));

            // Single-bit tamper in ciphertext or tag rejected.
            let mut tampered = wire;
            tampered[100] ^= 0x01;
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, sealed_epoch, &tampered),
                Err(GossipError::AuthenticationFailed)
            ));
            let mut tampered_tag = wire;
            tampered_tag[255] ^= 0x80;
            assert!(matches!(
                BlindedGossipEnvelope::open(&key, sealed_epoch, &tampered_tag),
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
            0,
            [1u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RevocationNotice(rev.clone()),
        )
        .expect("seal e0")
        .to_bytes();

        let post_rot_fault = SignedRootFaultEvidence::sign(
            &kp_root,
            RootFaultEvidence {
                epoch: 1,
                manifest_hash1: Hash::from_u64(11),
                manifest_hash2: Hash::from_u64(22),
                root_did: 1,
            },
            true,
            101,
        )
        .expect("sign post-rot fault");
        let env_e0_claiming_e1 = BlindedGossipEnvelope::seal(
            &key_e0,
            0,
            [2u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RootFaultEvidenceNotice(post_rot_fault),
        )
        .expect("seal e0 claiming e1")
        .to_bytes();

        let env_e0_cid_announce_e1 = BlindedGossipEnvelope::seal(
            &key_e0,
            0,
            [3u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_ROOT_MANIFEST,
                root_epoch: Some(1),
                cid: blake3_cid(b"test/announce", b"post-rot-manifest"),
                byte_len: 4096,
            },
        )
        .expect("seal e0 cid announce claiming e1")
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

        // Pre-rotation overlap key MUST NOT decrypt a root delta or CidAnnounce claiming post-rotation epoch 1.
        assert!(matches!(
            ring.open_envelope(&env_e0_claiming_e1, 12),
            Err(GossipError::PreRotationOverlapViolation {
                delta_epoch: 1,
                active_epoch: 1
            })
        ));
        assert!(matches!(
            ring.open_envelope(&env_e0_cid_announce_e1, 12),
            Err(GossipError::PreRotationOverlapViolation {
                delta_epoch: 1,
                active_epoch: 1
            })
        ));

        // Pre-rotation overlap key MUST reject root-scoped CidAnnounce omitting `root_epoch` (`None`)
        // across RootManifest, RootFault, and RecoveryVeto, while still allowing non-root Revocation.
        for (idx, kind) in [
            CID_ANNOUNCE_KIND_ROOT_MANIFEST,
            CID_ANNOUNCE_KIND_ROOT_FAULT,
            CID_ANNOUNCE_KIND_RECOVERY_VETO,
        ]
        .into_iter()
        .enumerate()
        {
            let mut nonce = [4u8; BLINDED_GOSSIP_NONCE_BYTES];
            nonce[0] = 4 + idx as u8;
            let env_e0_root_none = BlindedGossipEnvelope::seal(
                &key_e0,
                0,
                nonce,
                &GossipDelta::CidAnnounce {
                    kind,
                    root_epoch: None,
                    cid: blake3_cid(b"test/announce", &[kind]),
                    byte_len: 1024,
                },
            )
            .expect("seal e0 root cid announce with root_epoch None")
            .to_bytes();
            assert!(matches!(
                ring.open_envelope(&env_e0_root_none, 12),
                Err(GossipError::PreRotationOverlapViolation {
                    delta_epoch: 1,
                    active_epoch: 1
                })
            ));
        }
        let env_e0_rev_announce_none = BlindedGossipEnvelope::seal(
            &key_e0,
            0,
            [9u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::CidAnnounce {
                kind: CID_ANNOUNCE_KIND_REVOCATION,
                root_epoch: None,
                cid: blake3_cid(b"test/announce", b"pre-rot-pq-revocation"),
                byte_len: 2741,
            },
        )
        .expect("seal e0 non-root revocation cid announce")
        .to_bytes();
        let (_, rev_matched_ep, rev_used_overlap) = ring
            .open_envelope(&env_e0_rev_announce_none, 12)
            .expect("non-root CidAnnounce without root_epoch allowed during overlap");
        assert_eq!(rev_matched_ep, 0);
        assert!(rev_used_overlap);

        // Post-fetch inner epoch validation MUST reject spoofed announced_root_epoch and
        // post-rotation inner epochs on fetched root artifacts before apply/cache.
        assert!(matches!(
            validate_cid_announce_root_epoch(Some(0), 1, true, 0, 1),
            Err(GossipError::PreRotationOverlapViolation {
                delta_epoch: 1,
                active_epoch: 1
            })
        ));
        assert!(matches!(
            validate_cid_announce_root_epoch(None, 1, true, 0, 1),
            Err(GossipError::PreRotationOverlapViolation {
                delta_epoch: 1,
                active_epoch: 1
            })
        ));
        assert!(matches!(
            validate_cid_announce_root_epoch(Some(0), 1, false, 1, 1),
            Err(GossipError::ArtifactFetch(_))
        ));
        assert!(matches!(
            validate_cid_announce_root_epoch(Some(0), 2, false, 1, 1),
            Err(GossipError::ArtifactFetch(_))
        ));
        assert!(validate_cid_announce_root_epoch(Some(0), 0, true, 0, 1).is_ok());
        assert!(validate_cid_announce_root_epoch(Some(1), 1, false, 1, 1).is_ok());
        assert!(validate_cid_announce_root_epoch(None, 1, false, 1, 1).is_ok());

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

    #[test]
    fn same_key_epoch_rotation_retains_overlap_and_enforces_epoch_aad() {
        let shared_key = blake3::derive_key("test/gossip-key", b"same-key-epoch-rotation");
        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 9));

        let rev = SignedRevocation::sign(
            &kp_root,
            RevocationBody {
                target_cid: None,
                target_did: Some(88),
                issuer: 1,
                timestamp: 200,
            },
        )
        .expect("sign rev");
        let env_e0 = BlindedGossipEnvelope::seal(
            &shared_key,
            0,
            [9u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RevocationNotice(rev.clone()),
        )
        .expect("seal e0")
        .to_bytes();

        let mut ring = GossipKeyRing::with_overlap_window(0, shared_key, 2);
        // Rotate epoch 0 -> 1 keeping the same symmetric key.
        ring.rotate(1, shared_key, 20);
        assert_eq!(ring.active_epoch(), 1);
        assert_eq!(ring.overlap_keys().len(), 1);
        assert_eq!(ring.overlap_keys()[0].root_epoch, 0);

        // During overlap window (cp 20..=22), epoch-0 envelope opens via overlap entry (NOT active epoch 1).
        let (opened, matched_ep, used_overlap) =
            ring.open_envelope(&env_e0, 22).expect("same-key overlap");
        assert_eq!(matched_ep, 0);
        assert!(used_overlap);
        assert_eq!(opened, GossipDelta::RevocationNotice(rev));

        // Once overlap expires (cp 23 > 22), even with identical symmetric key bytes,
        // epoch-0 envelope MUST fail MAC under active epoch 1 AAD!
        assert!(matches!(
            ring.open_envelope(&env_e0, 23),
            Err(GossipError::AuthenticationFailed)
        ));
    }

    #[test]
    fn compact_gossip_codec_rejects_non_canonical_leb128() {
        // Construct a RevocationNotice payload with non-canonical issuer = [0x81, 0x00].
        let mut raw = Vec::new();
        raw.push(mesh_codec::gossip_codec::DELTA_TAG_REVOCATION);
        raw.extend_from_slice(&[0x11; 32]); // cid
        raw.push(0x00); // flags: neither target_cid nor target_did
        raw.extend_from_slice(&[0x81, 0x00]); // non-canonical LEB128 for 1
        raw.push(0x05); // timestamp = 5
        raw.extend_from_slice(&[0x22; 64]); // signature
        assert!(matches!(
            GossipDelta::decode_compact(&raw),
            Err(GossipError::MalformedPlaintext(_))
        ));
    }
}
