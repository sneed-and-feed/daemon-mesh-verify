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
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::{Gossip, TopicId};
use mesh_codec::envelope::{
    BlindedEnvelopeFrame, EnvelopeCodecError, ct_eq_16, epoch_aad_bytes, pad_plaintext,
    seal_with_primitives, unpad_plaintext,
};
use mesh_codec::gossip_codec::{CompactGossipDelta, GossipCodecError};
#[cfg(feature = "pq-mldsa")]
use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, Key, KeyExport, MlKem768,
    Seed,
};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
#[cfg(feature = "pq-mldsa")]
use sim_core::{AgileKeypair, SignatureMaterial, SignerBackend, verify_agile_raw};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, FaultEvidence, Hash, KeyRegistry, NodeState,
    RecoveryVetoBody, RevocationBody, RootFaultEvidence, SignedRecoveryVeto, SignedRevocation,
    Timestamp, WireError, blake3_cid, from_dag_cbor, merge_equivocators, merge_revocations,
    to_dag_cbor, verify_ed25519,
};
use subtle::{Choice, ConditionallySelectable};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cache::CidCache;
use crate::enrollment::RootTrustManifest;
use crate::pq_transport::is_pq_kem_negotiated;
use crate::root_recovery::{RootTrustLedger, apply_recovery_veto, ingest_root_manifest};
use crate::rotation::{KeyRotationLedger, KeyRotationRecord, RotationOutcome, apply_key_rotation};
use crate::store::{
    AsyncJournalFlusher, DurableGossipState, DurableJournalEntry, DurableNodeStore,
    DurableRecvRatchetState,
};
use crate::wire::MAX_FRAME_BYTES;

pub use mesh_codec::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
    BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_RATCHET_AAD_BYTES,
    BLINDED_GOSSIP_RATCHET_SALT_BYTES, BLINDED_GOSSIP_SENDER_SALT_BYTES,
    BLINDED_GOSSIP_SENDER_TAG_BYTES, BLINDED_GOSSIP_TAG_BYTES, BLINDED_GOSSIP_VERSION,
    BLINDED_GOSSIP_WIRE_BYTES, ct_eq_4, encode_ratchet_nonce, encode_sender_ratchet_nonce,
    epoch_step_aad_bytes, extract_ratchet_salt_from_nonce, extract_ratchet_step_from_nonce,
    extract_sender_salt_from_nonce, extract_sender_tag_from_nonce,
};
pub use mesh_codec::gossip_codec::{
    CID_ANNOUNCE_KIND_FAULT, CID_ANNOUNCE_KIND_GOSSIP_REKEY, CID_ANNOUNCE_KIND_KEY_ROTATION,
    CID_ANNOUNCE_KIND_RECOVERY_VETO, CID_ANNOUNCE_KIND_REVOCATION, CID_ANNOUNCE_KIND_ROOT_FAULT,
    CID_ANNOUNCE_KIND_ROOT_MANIFEST, DELTA_TAG_CID_ANNOUNCE,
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

/// Maximum bounded out-of-order skipped ratchet steps cached in `GossipKeyRing`.
pub const MAX_RATCHET_SKIP: u32 = 32;

/// Domain separation context for advancing the forward-secret symmetric gossip ratchet chain key.
pub const DOMAIN_GOSSIP_RATCHET: &str = "daemon-mesh/gossip-ratchet/v1";

/// Domain separation context for deriving the `StaticCompat` static gossip sub-root
/// (never instantiated in `GossipKeyMode::RatchetStrict`).
pub const DOMAIN_GOSSIP_STATIC_SUBROOT: &str = "daemon-mesh/gossip-static-subroot/v1";

/// Domain separation context for deriving the per-epoch blinded sender routing tag key.
pub const DOMAIN_GOSSIP_SENDER_TAG_KEY: &str = "daemon-mesh/gossip-sender-tag-key/v1";

/// Domain separation context for deriving the post-compromise ML-KEM-768 rekey chaining key.
pub const DOMAIN_GOSSIP_REKEY_CHAIN: &str = "daemon-mesh/gossip-rekey-chain/v1";

/// Domain separation context for deriving per-sender forward-secret ratchet chain roots.
pub const DOMAIN_GOSSIP_SENDER_RATCHET: &str = "daemon-mesh/gossip-sender-ratchet/v1";

/// Domain separation context for deriving the legacy 2-node single-chain ratchet root.
const DOMAIN_GOSSIP_LEGACY_RATCHET: &str = "daemon-mesh/gossip-legacy-ratchet/v1";

/// Domain separation context for mixing FIPS 203 ML-KEM-768 shared secrets into `GossipKeyRing`
/// and signing `GossipRekeyBundle` payloads.
pub const DOMAIN_GOSSIP_PQ_REKEY: &str = "daemon-mesh/gossip-pq-rekey/v1";

const DOMAIN_GOSSIP_RATCHET_ENC: &str = "daemon-mesh/gossip-ratchet-enc/v1";
const DOMAIN_GOSSIP_RATCHET_MAC: &str = "daemon-mesh/gossip-ratchet-mac/v1";

#[cfg(feature = "pq-mldsa")]
const DOMAIN_GOSSIP_PQ_REKEY_SEED: &str = "daemon-mesh/gossip-pq-rekey-seed/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_GOSSIP_PQ_REKEY_WRAP_ENC: &str = "daemon-mesh/gossip-pq-rekey-wrap-enc/v1";
#[cfg(feature = "pq-mldsa")]
const DOMAIN_GOSSIP_PQ_REKEY_WRAP_MAC: &str = "daemon-mesh/gossip-pq-rekey-wrap-mac/v1";

/// FIPS 203 ML-KEM-768 decapsulation seed size in bytes.
#[cfg(feature = "pq-mldsa")]
pub const MLKEM768_SEED_BYTES: usize = 64;
/// FIPS 203 ML-KEM-768 encapsulation (public) key size in bytes.
#[cfg(feature = "pq-mldsa")]
pub const MLKEM768_ENCAP_KEY_BYTES: usize = 1_184;
/// FIPS 203 ML-KEM-768 ciphertext size in bytes.
#[cfg(feature = "pq-mldsa")]
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1_088;
/// FIPS 203 ML-KEM-768 shared secret size in bytes.
#[cfg(feature = "pq-mldsa")]
pub const MLKEM768_SHARED_SECRET_BYTES: usize = 32;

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
    #[error(
        "ratchet envelope replay or out-of-window step {step} (valid window [{recv_floor}..={max_step}])"
    )]
    RatchetReplayOrOutOfWindow {
        step: u32,
        recv_floor: u32,
        max_step: u32,
    },
    #[error(
        "gossip PQ rekey generation {candidate_gen} must strictly exceed current generation {current_gen}"
    )]
    NonMonotonicRekeyGen {
        candidate_gen: u64,
        current_gen: u64,
    },
    #[error("gossip ML-KEM-768 rekey error: {0}")]
    PqRekey(String),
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
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let mut req = [0u8; ARTIFACT_REQ_BYTES];
            if recv.read_exact(&mut req).await.is_err() {
                let _ = send.finish();
                continue;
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
        }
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

/// Fetch a bounded out-of-band artifact from `peer` over a pooled `DAEMON_ARTIFACT_ALPN`
/// connection, keeping the connection open for reuse on normal completion and evicting on
/// transport, timeout, length, or BLAKE3 CID verification failure.
pub async fn fetch_artifact_over_quic_pooled(
    endpoint: &Endpoint,
    pool: &crate::pool::QuicConnectionPool,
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
    let peer_id = peer.id;
    let res = timeout(fetch_timeout, async move {
        let (conn, mut send, mut recv) =
            pool.open_bi(endpoint, peer, DAEMON_ARTIFACT_ALPN)
                .await
                .map_err(|e| GossipError::ArtifactFetch(format!("pooled open_bi failed: {e}")))?;

        let mut req = [0u8; ARTIFACT_REQ_BYTES];
        req[0] = kind;
        req[1..].copy_from_slice(&cid.0);
        if let Err(e) = send.write_all(&req).await {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            conn.close(0u32.into(), b"write-error");
            return Err(GossipError::ArtifactFetch(format!("write req failed: {e}")));
        }
        let _ = send.finish();

        let mut hdr = [0u8; ARTIFACT_RESP_HEADER_BYTES];
        if let Err(e) = recv.read_exact(&mut hdr).await {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            conn.close(0u32.into(), b"read-error");
            return Err(GossipError::ArtifactFetch(format!(
                "read header failed: {e}"
            )));
        }

        if hdr[0] != ARTIFACT_STATUS_OK {
            if hdr[0] != ARTIFACT_STATUS_NOT_FOUND {
                pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
                conn.close(0u32.into(), b"bad-status");
            }
            return Err(GossipError::ArtifactFetch(format!(
                "peer returned artifact status 0x{:02x}",
                hdr[0]
            )));
        }
        let declared_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        if declared_len != expected_byte_len || (declared_len as usize) > MAX_ARTIFACT_BYTES {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            conn.close(0u32.into(), b"length-mismatch");
            return Err(GossipError::ArtifactFetch(format!(
                "artifact length mismatch: declared {declared_len}, announced {expected_byte_len}"
            )));
        }

        let mut buf = vec![0u8; declared_len as usize];
        if let Err(e) = recv.read_exact(&mut buf).await {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            conn.close(0u32.into(), b"read-error");
            return Err(GossipError::ArtifactFetch(format!(
                "read payload failed: {e}"
            )));
        }

        let computed = ArtifactStore::compute_cid(&buf);
        if computed != cid {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            conn.close(0u32.into(), b"cid-mismatch");
            return Err(GossipError::ArtifactFetch(
                "fetched artifact failed BLAKE3 CID verification".to_owned(),
            ));
        }
        Ok(buf)
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_) => {
            pool.evict(peer_id, DAEMON_ARTIFACT_ALPN);
            Err(GossipError::ArtifactFetch(
                "artifact fetch timed out".to_owned(),
            ))
        }
    }
}

/// Entry retained in the bounded gossip key overlap ring after an owner-root rotation.
///
/// Implements `Zeroize` + `ZeroizeOnDrop` so retired symmetric keys are wiped from memory
/// immediately on eviction, pruning, or drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapKeyEntry {
    pub root_epoch: u64,
    pub key: [u8; 32],
    /// Maximum checkpoint epoch through which pre-rotation envelopes sealed under this key
    /// remain decryptable (`rotated_at_checkpoint_epoch + overlap_window_epochs`).
    pub valid_until_checkpoint_epoch: u64,
}

impl Zeroize for OverlapKeyEntry {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for OverlapKeyEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OverlapKeyEntry {}

/// Operating mode controlling whether a domain-separated static symmetric sub-root is
/// retained in `GossipKeyRing` RAM (`StaticCompat`) or eliminated completely (`RatchetStrict`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GossipKeyMode {
    #[default]
    StaticCompat,
    RatchetStrict,
}

/// Derive the `StaticCompat` static symmetric sub-root from a transient `epoch_root`.
///
/// Shares zero preimage with any ratchet chain key, sender tag key, or ML-KEM rekey chain key.
#[must_use]
pub fn derive_static_subroot(epoch_root: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_STATIC_SUBROOT, epoch_root))
}

/// Derive a per-sender forward-secret ratchet chain root `k_{0, did}` from `epoch_root` and `did`:
/// `BLAKE3_derive(DOMAIN_GOSSIP_SENDER_RATCHET, epoch_root || did.to_be_bytes())`.
#[must_use]
pub fn derive_sender_ratchet_root(epoch_root: &[u8; 32], did: Did) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0u8; 40]);
    input[..32].copy_from_slice(epoch_root);
    input[32..].copy_from_slice(&did.to_be_bytes());
    Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_SENDER_RATCHET, &*input))
}

/// Derive the 4-byte blinded per-message sender routing tag (zero cleartext DIDs on wire):
/// `blake3::keyed_hash(epoch_tag_key, step_be || salt_16 || sender_did_be)[0..4]`.
#[must_use]
pub fn derive_blinded_sender_tag(
    epoch_tag_key: &[u8; 32],
    step: u32,
    salt_16: &[u8; BLINDED_GOSSIP_SENDER_SALT_BYTES],
    sender_did: Did,
) -> [u8; BLINDED_GOSSIP_SENDER_TAG_BYTES] {
    let mut hasher = blake3::Hasher::new_keyed(epoch_tag_key);
    hasher.update(&step.to_be_bytes());
    hasher.update(salt_16);
    hasher.update(&sender_did.to_be_bytes());
    let digest = hasher.finalize();
    let mut tag = [0u8; BLINDED_GOSSIP_SENDER_TAG_BYTES];
    tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_SENDER_TAG_BYTES]);
    tag
}

/// Per-sender receive ratchet state with bounded out-of-order skipped-key cache.
///
/// Implements `Zeroize` + `ZeroizeOnDrop` so chain and skipped step keys are wiped from RAM
/// immediately upon consumption, rotation, re-keying, or drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvRatchetState {
    chain_key: Zeroizing<[u8; 32]>,
    chain_step: u32,
    floor: u32,
    skipped_keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    consumed_steps: BTreeSet<u32>,
}

impl RecvRatchetState {
    #[must_use]
    pub fn new(chain_key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            chain_key,
            chain_step: 0,
            floor: 0,
            skipped_keys: BTreeMap::new(),
            consumed_steps: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn chain_key(&self) -> &[u8; 32] {
        &self.chain_key
    }

    #[must_use]
    pub const fn chain_step(&self) -> u32 {
        self.chain_step
    }

    #[must_use]
    pub const fn floor(&self) -> u32 {
        self.floor
    }

    #[must_use]
    pub fn skipped_keys_len(&self) -> usize {
        self.skipped_keys.len()
    }

    #[must_use]
    pub const fn consumed_steps(&self) -> &BTreeSet<u32> {
        &self.consumed_steps
    }

    #[must_use]
    pub const fn skipped_keys(&self) -> &BTreeMap<u32, Zeroizing<[u8; 32]>> {
        &self.skipped_keys
    }

    fn prune_below_floor(&mut self) {
        let stale_steps: Vec<u32> = self
            .skipped_keys
            .keys()
            .copied()
            .take_while(|&k| k < self.floor)
            .collect();
        for stale in stale_steps {
            if let Some(mut k) = self.skipped_keys.remove(&stale) {
                k.zeroize();
            }
        }
    }

    /// Resolve a candidate step key without mutating `self`, verifying step bounds and replay state.
    #[allow(clippy::type_complexity)]
    fn derive_candidate_step(
        &self,
        step: u32,
    ) -> Result<
        (
            Zeroizing<[u8; 32]>,
            Vec<(u32, Zeroizing<[u8; 32]>)>,
            Option<(Zeroizing<[u8; 32]>, u32)>,
        ),
        GossipError,
    > {
        let max_step = self.floor.saturating_add(MAX_RATCHET_SKIP);
        if step < self.floor || step > max_step || self.consumed_steps.contains(&step) {
            return Err(GossipError::RatchetReplayOrOutOfWindow {
                step,
                recv_floor: self.floor,
                max_step,
            });
        }

        let mut derived_skipped: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::new();
        if step < self.chain_step {
            let Some(cached) = self.skipped_keys.get(&step) else {
                return Err(GossipError::RatchetReplayOrOutOfWindow {
                    step,
                    recv_floor: self.floor,
                    max_step,
                });
            };
            Ok((Zeroizing::new(**cached), derived_skipped, None))
        } else {
            let mut cur_chain = Zeroizing::new(*self.chain_key);
            for s in self.chain_step..step {
                derived_skipped.push((s, Zeroizing::new(*cur_chain)));
                let next = kdf_ratchet(&cur_chain);
                *cur_chain = *next;
            }
            let step_key = Zeroizing::new(*cur_chain);
            let next_after_step = kdf_ratchet(&cur_chain);
            let next_step = step
                .checked_add(1)
                .ok_or(GossipError::RatchetReplayOrOutOfWindow {
                    step,
                    recv_floor: self.floor,
                    max_step,
                })?;
            Ok((
                step_key,
                derived_skipped,
                Some((next_after_step, next_step)),
            ))
        }
    }

    /// Commit an authenticated step consumption, zeroizing consumed and stale skipped keys immediately.
    fn commit_step(
        &mut self,
        step: u32,
        derived_skipped: Vec<(u32, Zeroizing<[u8; 32]>)>,
        next_chain_state: Option<(Zeroizing<[u8; 32]>, u32)>,
    ) {
        if let Some((new_chain, new_chain_step)) = next_chain_state {
            for (skipped_step, skipped_key) in derived_skipped {
                self.skipped_keys.insert(skipped_step, skipped_key);
            }
            self.chain_key.zeroize();
            *self.chain_key = *new_chain;
            self.chain_step = new_chain_step;
        } else if let Some(mut consumed_key) = self.skipped_keys.remove(&step) {
            consumed_key.zeroize();
        }

        self.consumed_steps.insert(step);
        while self.consumed_steps.remove(&self.floor) {
            self.floor = self.floor.saturating_add(1);
        }
        self.prune_below_floor();
    }
}

impl Zeroize for RecvRatchetState {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
        self.consumed_steps.clear();
    }
}

impl Drop for RecvRatchetState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RecvRatchetState {}

/// Pre-authenticated Option A v2 per-sender ratcheted gossip envelope ready for single-pass
/// commit under a write lock without decrypting a second time.
///
/// Implements `Zeroize` + `Drop` + `ZeroizeOnDrop` so derived skipped step keys and next chain
/// key material are wiped from memory immediately if dropped before commit.
#[derive(Debug)]
pub struct PreparedSenderRatchetOpen {
    pub delta: GossipDelta,
    pub active_epoch: u64,
    pub sender_did: Did,
    pub step: u32,
    derived_skipped: Vec<(u32, Zeroizing<[u8; 32]>)>,
    next_chain_state: Option<(Zeroizing<[u8; 32]>, u32)>,
    expected_rekey_gen: u64,
    expected_chain_step: u32,
}

impl Zeroize for PreparedSenderRatchetOpen {
    fn zeroize(&mut self) {
        for (_, key) in &mut self.derived_skipped {
            key.zeroize();
        }
        self.derived_skipped.clear();
        if let Some((ref mut chain_key, _)) = self.next_chain_state {
            chain_key.zeroize();
        }
        self.next_chain_state = None;
    }
}

impl Drop for PreparedSenderRatchetOpen {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PreparedSenderRatchetOpen {}

/// Bounded ring of symmetric `mesh_gossip_key`s supporting seamless owner-root rotation,
/// domain-separated forward-secret sub-roots (zero `epoch_root` RAM retention and optional
/// `GossipKeyMode::RatchetStrict` with zero static key in RAM), per-sender Option A v2 Sender
/// Keys for $N \ge 3$ daemons (exact 256 B wire envelopes), and FIPS 203 `ML-KEM-768`
/// post-compromise security (PCS) re-keying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipKeyRing {
    mode: GossipKeyMode,
    active_epoch: u64,
    /// Domain-separated static sub-root present ONLY in `StaticCompat`; always `None` in `RatchetStrict`.
    static_key: Option<Zeroizing<[u8; 32]>>,
    /// Domain-separated sub-root deriving 4-byte blinded per-message sender routing tags.
    epoch_tag_key: Zeroizing<[u8; 32]>,
    /// Domain-separated sub-root chaining into `apply_mlkem_rekey`.
    rekey_chaining_key: Zeroizing<[u8; 32]>,
    overlap_keys: Vec<OverlapKeyEntry>,
    max_overlap_keys: usize,
    overlap_window_epochs: u64,
    local_did: Did,
    enrolled_peers: BTreeSet<Did>,
    send_chain_key: Zeroizing<[u8; 32]>,
    send_step: u32,
    recv_chains: BTreeMap<Did, RecvRatchetState>,
    legacy_recv_state: RecvRatchetState,
    sender_keys_enabled: bool,
    rekey_gen: u64,
}

impl Zeroize for GossipKeyRing {
    fn zeroize(&mut self) {
        if let Some(ref mut sk) = self.static_key {
            sk.zeroize();
        }
        self.static_key = None;
        self.epoch_tag_key.zeroize();
        self.rekey_chaining_key.zeroize();
        self.send_chain_key.zeroize();
        for entry in &mut self.overlap_keys {
            entry.zeroize();
        }
        self.overlap_keys.clear();
        for recv in self.recv_chains.values_mut() {
            recv.zeroize();
        }
        self.recv_chains.clear();
        self.legacy_recv_state.zeroize();
    }
}

impl Drop for GossipKeyRing {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for GossipKeyRing {}

fn kdf_ratchet(chain_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_RATCHET, chain_key))
}

fn derive_ratchet_step_subkeys(
    step_chain_key: &[u8; 32],
    step: u32,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut material = Zeroizing::new([0u8; 36]);
    material[..32].copy_from_slice(step_chain_key);
    material[32..].copy_from_slice(&step.to_le_bytes());
    let enc = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_RATCHET_ENC, &*material));
    let mac = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_RATCHET_MAC, &*material));
    (enc, mac)
}

fn kdf_pq_rekey(
    rekey_chaining_key: &[u8; 32],
    mlkem_shared_secret: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(rekey_chaining_key);
    ikm[32..].copy_from_slice(mlkem_shared_secret);
    Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_PQ_REKEY, &*ikm))
}

struct DerivedEpochSubroots {
    static_key: Option<Zeroizing<[u8; 32]>>,
    epoch_tag_key: Zeroizing<[u8; 32]>,
    rekey_chaining_key: Zeroizing<[u8; 32]>,
    send_chain_key: Zeroizing<[u8; 32]>,
    recv_chains: BTreeMap<Did, RecvRatchetState>,
    legacy_recv_state: RecvRatchetState,
}

fn derive_epoch_subroots(
    mut epoch_root: Zeroizing<[u8; 32]>,
    mode: GossipKeyMode,
    local_did: Did,
    enrolled_peers: &BTreeSet<Did>,
    sender_keys_enabled: bool,
) -> DerivedEpochSubroots {
    let static_key = match mode {
        GossipKeyMode::StaticCompat => Some(derive_static_subroot(&epoch_root)),
        GossipKeyMode::RatchetStrict => None,
    };
    let epoch_tag_key = Zeroizing::new(blake3::derive_key(
        DOMAIN_GOSSIP_SENDER_TAG_KEY,
        &*epoch_root,
    ));
    let rekey_chaining_key =
        Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_REKEY_CHAIN, &*epoch_root));

    let (send_chain_key, recv_chains, legacy_recv_state) = if sender_keys_enabled {
        let send_root = derive_sender_ratchet_root(&epoch_root, local_did);
        let mut chains = BTreeMap::new();
        for &peer_did in enrolled_peers {
            // Do NOT retain a duplicate `k_{0, local_did}` in `recv_chains` so advancing
            // `send_chain_key` immediately erases `k_{0, local_did}` from local RAM.
            if peer_did != local_did {
                chains.insert(
                    peer_did,
                    RecvRatchetState::new(derive_sender_ratchet_root(&epoch_root, peer_did)),
                );
            }
        }
        (
            send_root,
            chains,
            RecvRatchetState::new(Zeroizing::new([0u8; 32])),
        )
    } else {
        let legacy_root = Zeroizing::new(blake3::derive_key(
            DOMAIN_GOSSIP_LEGACY_RATCHET,
            &*epoch_root,
        ));
        (
            legacy_root.clone(),
            BTreeMap::new(),
            RecvRatchetState::new(legacy_root),
        )
    };

    // Immediately zeroize the transient epoch root before returning.
    epoch_root.zeroize();

    DerivedEpochSubroots {
        static_key,
        epoch_tag_key,
        rekey_chaining_key,
        send_chain_key,
        recv_chains,
        legacy_recv_state,
    }
}

impl GossipKeyRing {
    /// Create a fresh legacy-compatible `GossipKeyRing` at `root_epoch` with `initial_key`,
    /// `GossipKeyMode::StaticCompat`, and default bounded overlap (`MAX_GOSSIP_OVERLAP_KEYS = 1`,
    /// `DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS = 2`).
    ///
    /// Derives domain-separated sub-roots from `initial_key` and immediately zeroizes the
    /// transient `epoch_root` preimage before returning.
    #[must_use]
    pub fn new(root_epoch: u64, mut initial_key: [u8; 32]) -> Self {
        let ring =
            Self::with_overlap_window(root_epoch, initial_key, DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS);
        initial_key.zeroize();
        ring
    }

    /// Create a legacy-compatible `GossipKeyRing` with an explicit checkpoint-epoch overlap window.
    #[must_use]
    pub fn with_overlap_window(
        root_epoch: u64,
        mut initial_key: [u8; 32],
        overlap_window_epochs: u64,
    ) -> Self {
        let enrolled_peers = BTreeSet::new();
        let sub = derive_epoch_subroots(
            Zeroizing::new(initial_key),
            GossipKeyMode::StaticCompat,
            0,
            &enrolled_peers,
            false,
        );
        initial_key.zeroize();
        Self {
            mode: GossipKeyMode::StaticCompat,
            active_epoch: root_epoch,
            static_key: sub.static_key,
            epoch_tag_key: sub.epoch_tag_key,
            rekey_chaining_key: sub.rekey_chaining_key,
            overlap_keys: Vec::new(),
            max_overlap_keys: MAX_GOSSIP_OVERLAP_KEYS,
            overlap_window_epochs,
            local_did: 0,
            enrolled_peers,
            send_chain_key: sub.send_chain_key,
            send_step: 0,
            recv_chains: sub.recv_chains,
            legacy_recv_state: sub.legacy_recv_state,
            sender_keys_enabled: false,
            rekey_gen: 0,
        }
    }

    /// Create a multi-daemon ($N \ge 3$) `GossipKeyRing` with per-sender Option A v2 Sender Keys
    /// and explicit [`GossipKeyMode`] (`StaticCompat` or `RatchetStrict`).
    ///
    /// Derives strictly domain-separated sub-roots (`static_key` only in `StaticCompat`,
    /// `epoch_tag_key`, `rekey_chaining_key`, `send_chain_key`, and per-peer `recv_chains`) and
    /// immediately zeroizes the transient `epoch_root` before returning.
    #[must_use]
    pub fn new_for_mesh(
        root_epoch: u64,
        mut initial_key: [u8; 32],
        local_did: Did,
        enrolled_peers: BTreeSet<Did>,
        mode: GossipKeyMode,
    ) -> Self {
        let ring = Self::with_overlap_window_for_mesh(
            root_epoch,
            initial_key,
            DEFAULT_GOSSIP_KEY_OVERLAP_EPOCHS,
            local_did,
            enrolled_peers,
            mode,
        );
        initial_key.zeroize();
        ring
    }

    /// Create a multi-daemon `GossipKeyRing` with an explicit checkpoint-epoch overlap window.
    #[must_use]
    pub fn with_overlap_window_for_mesh(
        root_epoch: u64,
        mut initial_key: [u8; 32],
        overlap_window_epochs: u64,
        local_did: Did,
        enrolled_peers: BTreeSet<Did>,
        mode: GossipKeyMode,
    ) -> Self {
        let sub = derive_epoch_subroots(
            Zeroizing::new(initial_key),
            mode,
            local_did,
            &enrolled_peers,
            true,
        );
        initial_key.zeroize();
        Self {
            mode,
            active_epoch: root_epoch,
            static_key: sub.static_key,
            epoch_tag_key: sub.epoch_tag_key,
            rekey_chaining_key: sub.rekey_chaining_key,
            overlap_keys: Vec::new(),
            max_overlap_keys: MAX_GOSSIP_OVERLAP_KEYS,
            overlap_window_epochs,
            local_did,
            enrolled_peers,
            send_chain_key: sub.send_chain_key,
            send_step: 0,
            recv_chains: sub.recv_chains,
            legacy_recv_state: sub.legacy_recv_state,
            sender_keys_enabled: true,
            rekey_gen: 0,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> GossipKeyMode {
        self.mode
    }

    #[must_use]
    pub const fn has_static_key(&self) -> bool {
        self.static_key.is_some()
    }

    /// Return the domain-separated `StaticCompat` static sub-root, or `None` in `RatchetStrict`.
    #[must_use]
    pub fn static_key(&self) -> Option<&[u8; 32]> {
        self.static_key.as_deref()
    }

    /// Alias for [`Self::static_key`]: returns `None` in `GossipKeyMode::RatchetStrict`.
    #[must_use]
    pub fn active_key(&self) -> Option<&[u8; 32]> {
        self.static_key()
    }

    #[must_use]
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    #[must_use]
    pub fn overlap_keys(&self) -> &[OverlapKeyEntry] {
        &self.overlap_keys
    }

    #[must_use]
    pub const fn overlap_window_epochs(&self) -> u64 {
        self.overlap_window_epochs
    }

    #[must_use]
    pub const fn local_did(&self) -> Did {
        self.local_did
    }

    #[must_use]
    pub const fn enrolled_peers(&self) -> &BTreeSet<Did> {
        &self.enrolled_peers
    }

    #[must_use]
    pub const fn sender_keys_enabled(&self) -> bool {
        self.sender_keys_enabled
    }

    /// Current forward-secret send ratchet chain key.
    #[must_use]
    pub fn send_chain_key(&self) -> &[u8; 32] {
        &self.send_chain_key
    }

    /// Current forward-secret legacy single-chain receive key (unused when per-sender keys are enabled).
    #[must_use]
    pub fn recv_chain_key(&self) -> &[u8; 32] {
        self.legacy_recv_state.chain_key()
    }

    /// Next outgoing ratchet step counter.
    #[must_use]
    pub const fn send_step(&self) -> u32 {
        self.send_step
    }

    /// Lowest unconsumed receive ratchet step (legacy single-chain floor, or maximum peer floor in mesh mode).
    #[must_use]
    pub fn recv_floor(&self) -> u32 {
        if self.sender_keys_enabled {
            self.recv_chains
                .values()
                .map(RecvRatchetState::floor)
                .max()
                .unwrap_or(0)
        } else {
            self.legacy_recv_state.floor()
        }
    }

    /// Lowest unconsumed receive ratchet step for a specific enrolled peer `sender`.
    #[must_use]
    pub fn recv_floor_for(&self, sender: Did) -> Option<u32> {
        self.recv_chains.get(&sender).map(RecvRatchetState::floor)
    }

    /// Inspect a specific enrolled peer's per-sender [`RecvRatchetState`].
    #[must_use]
    pub fn recv_chain_state(&self, sender: Did) -> Option<&RecvRatchetState> {
        self.recv_chains.get(&sender)
    }

    /// Inspect all per-sender receive ratchet states indexed by peer DID.
    #[must_use]
    pub const fn recv_chains(&self) -> &BTreeMap<Did, RecvRatchetState> {
        &self.recv_chains
    }

    /// Number of currently cached out-of-order skipped step keys (`<= MAX_RATCHET_SKIP` per sender).
    #[must_use]
    pub fn skipped_keys_len(&self) -> usize {
        if self.sender_keys_enabled {
            self.total_skipped_keys_len()
        } else {
            self.legacy_recv_state.skipped_keys_len()
        }
    }

    /// Number of currently cached skipped step keys for a specific enrolled peer `sender`.
    #[must_use]
    pub fn skipped_keys_len_for(&self, sender: Did) -> usize {
        self.recv_chains
            .get(&sender)
            .map_or(0, RecvRatchetState::skipped_keys_len)
    }

    /// Total cached skipped step keys across all enrolled peers.
    #[must_use]
    pub fn total_skipped_keys_len(&self) -> usize {
        self.recv_chains
            .values()
            .map(RecvRatchetState::skipped_keys_len)
            .sum()
    }

    /// Current strictly monotonic ML-KEM-768 PCS rekey generation.
    #[must_use]
    pub const fn rekey_gen(&self) -> u64 {
        self.rekey_gen
    }

    /// Derive domain-separated nonce material without requiring `static_key` to be present.
    pub(crate) fn nonce_key_material(&self) -> Zeroizing<[u8; 32]> {
        let mut h = blake3::Hasher::new_derive_key(DOMAIN_GOSSIP_NONCE);
        h.update(&*self.epoch_tag_key);
        h.update(&*self.rekey_chaining_key);
        if let Some(ref sk) = self.static_key {
            h.update(&**sk);
        }
        Zeroizing::new(*h.finalize().as_bytes())
    }

    /// Rotate to `(new_epoch, new_epoch_root)`, deriving fresh domain-separated sub-roots and
    /// immediately zeroizing `new_epoch_root`.
    ///
    /// In `StaticCompat`, moves the retiring `static_key` into the bounded overlap ring valid
    /// through `current_checkpoint_epoch + overlap_window_epochs`. In `RatchetStrict`, zero
    /// static key is created or retained across rotations.
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        mut new_epoch_root: [u8; 32],
        current_checkpoint_epoch: u64,
        new_enrolled_peers: Option<&BTreeSet<Did>>,
    ) {
        if let Some(peers) = new_enrolled_peers {
            self.enrolled_peers = peers.clone();
            self.sender_keys_enabled = true;
        }
        let sub = derive_epoch_subroots(
            Zeroizing::new(new_epoch_root),
            self.mode,
            self.local_did,
            &self.enrolled_peers,
            self.sender_keys_enabled,
        );
        new_epoch_root.zeroize();

        if let Some(ref old_sk) = self.static_key
            && (sub.static_key.as_deref() != Some(&**old_sk) || new_epoch != self.active_epoch)
        {
            let entry = OverlapKeyEntry {
                root_epoch: self.active_epoch,
                key: **old_sk,
                valid_until_checkpoint_epoch: current_checkpoint_epoch
                    .saturating_add(self.overlap_window_epochs),
            };
            self.overlap_keys.insert(0, entry);
            self.overlap_keys.truncate(self.max_overlap_keys);
        }

        if let Some(ref mut sk) = self.static_key {
            sk.zeroize();
        }
        self.epoch_tag_key.zeroize();
        self.rekey_chaining_key.zeroize();
        self.send_chain_key.zeroize();
        for recv in self.recv_chains.values_mut() {
            recv.zeroize();
        }
        self.recv_chains.clear();
        self.legacy_recv_state.zeroize();

        self.active_epoch = new_epoch;
        self.static_key = sub.static_key;
        self.epoch_tag_key = sub.epoch_tag_key;
        self.rekey_chaining_key = sub.rekey_chaining_key;
        self.send_chain_key = sub.send_chain_key;
        self.send_step = 0;
        self.recv_chains = sub.recv_chains;
        self.legacy_recv_state = sub.legacy_recv_state;
    }

    /// Rotate to `(new_epoch, new_key)`, preserving the current enrolled peer set.
    pub fn rotate(&mut self, new_epoch: u64, mut new_key: [u8; 32], current_checkpoint_epoch: u64) {
        self.rotate_epoch(new_epoch, new_key, current_checkpoint_epoch, None);
        new_key.zeroize();
    }

    /// Evict any overlap key whose checkpoint-epoch window has elapsed (zeroizing evicted keys on drop).
    pub fn prune_expired(&mut self, current_checkpoint_epoch: u64) {
        self.overlap_keys
            .retain(|entry| current_checkpoint_epoch <= entry.valid_until_checkpoint_epoch);
    }

    /// Seal `delta` into an exact 256-byte forward-secret Option A v2 per-sender ratcheted
    /// envelope (`version = 0x01`, `nonce = encode_sender_ratchet_nonce(step, sender_tag, salt_16)`,
    /// 12-byte AAD `epoch_step_aad_bytes(active_epoch, step)`).
    ///
    /// Immediately advances `send_chain_key = kdf_ratchet(send_chain_key)` and zeroizes
    /// the previous chain key and per-step encryption/MAC subkeys. Zero cleartext DIDs appear on wire.
    pub fn seal_sender_ratcheted_envelope(
        &mut self,
        delta: &GossipDelta,
        salt_16: [u8; BLINDED_GOSSIP_SENDER_SALT_BYTES],
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let plain = delta.encode_compact()?;
        let padded = Zeroizing::new(pad_plaintext(&plain)?);
        let step = self.send_step;
        let next_step = step
            .checked_add(1)
            .ok_or(GossipError::RatchetReplayOrOutOfWindow {
                step,
                recv_floor: self.recv_floor(),
                max_step: u32::MAX,
            })?;

        let sender_tag =
            derive_blinded_sender_tag(&self.epoch_tag_key, step, &salt_16, self.local_did);
        let nonce = encode_sender_ratchet_nonce(step, sender_tag, salt_16);
        let aad = epoch_step_aad_bytes(self.active_epoch, step);
        let (enc_key, mac_key) = derive_ratchet_step_subkeys(&self.send_chain_key, step);
        let stream = Zeroizing::new(BlindedGossipEnvelope::keystream(
            &enc_key,
            BLINDED_GOSSIP_VERSION,
            &nonce,
        ));

        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
            ciphertext[i] = padded[i] ^ stream[i];
        }
        let tag = BlindedGossipEnvelope::compute_mac_with_aad(
            &mac_key,
            BLINDED_GOSSIP_VERSION,
            &nonce,
            &aad,
            &ciphertext,
        );

        let next_chain = kdf_ratchet(&self.send_chain_key);
        self.send_chain_key.zeroize();
        *self.send_chain_key = *next_chain;
        self.send_step = next_step;

        Ok(BlindedGossipEnvelope {
            version: BLINDED_GOSSIP_VERSION,
            nonce,
            ciphertext,
            tag,
        })
    }

    /// Authenticate and decrypt a 256-byte Option A v2 per-sender ratcheted envelope under an
    /// immutable `&self` borrow (zero write lock required on forged or replayed frames).
    ///
    /// Pass the returned [`PreparedSenderRatchetOpen`] to
    /// [`Self::commit_prepared_sender_ratchet`] under a write lock to advance the sender's
    /// ratchet state in a single pass without decrypting a second time.
    pub fn prepare_sender_ratchet_open(
        &self,
        raw: &[u8],
    ) -> Result<PreparedSenderRatchetOpen, GossipError> {
        let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
        let step = extract_ratchet_step_from_nonce(&frame.nonce);
        let wire_tag = extract_sender_tag_from_nonce(&frame.nonce);
        let salt_16 = extract_sender_salt_from_nonce(&frame.nonce);

        // Scan every enrolled peer unconditionally via constant-time 4-byte comparison.
        let mut candidates: Vec<Did> = Vec::new();
        for &peer_did in self.recv_chains.keys() {
            let expected_tag =
                derive_blinded_sender_tag(&self.epoch_tag_key, step, &salt_16, peer_did);
            if ct_eq_4(&expected_tag, &wire_tag) {
                candidates.push(peer_did);
            }
        }
        if candidates.is_empty() {
            return Err(GossipError::AuthenticationFailed);
        }

        let aad = epoch_step_aad_bytes(self.active_epoch, step);
        let mut window_err: Option<GossipError> = None;

        for peer_did in candidates {
            let Some(recv_state) = self.recv_chains.get(&peer_did) else {
                continue;
            };
            let expected_chain_step = recv_state.chain_step();
            let (candidate_step_key, derived_skipped, next_chain_state) =
                match recv_state.derive_candidate_step(step) {
                    Ok(v) => v,
                    Err(err) => {
                        if window_err.is_none() {
                            window_err = Some(err);
                        }
                        continue;
                    }
                };

            let (enc_key, mac_key) = derive_ratchet_step_subkeys(&candidate_step_key, step);
            match BlindedGossipEnvelope::open_frame_ct(&enc_key, &mac_key, &aad, raw) {
                Ok(delta) => {
                    return Ok(PreparedSenderRatchetOpen {
                        delta,
                        active_epoch: self.active_epoch,
                        sender_did: peer_did,
                        step,
                        derived_skipped,
                        next_chain_state,
                        expected_rekey_gen: self.rekey_gen,
                        expected_chain_step,
                    });
                }
                Err(GossipError::AuthenticationFailed) => {}
                Err(other) => return Err(other),
            }
        }

        if let Some(err) = window_err {
            return Err(err);
        }
        Err(GossipError::AuthenticationFailed)
    }

    /// Commit a pre-authenticated [`PreparedSenderRatchetOpen`] without decrypting a second time.
    ///
    /// Verifies `self.active_epoch == prepared.active_epoch`,
    /// `self.rekey_gen == prepared.expected_rekey_gen`, and that `prepared.step` is still
    /// unconsumed and consistent with the sender's current ratchet state. Returns
    /// `Err(GossipError::RatchetReplayOrOutOfWindow { .. })` if `step` was already consumed,
    /// or `Err(GossipError::AuthenticationFailed)` if a concurrent rotation/rekey/chain advance
    /// raced with preparation.
    pub fn commit_prepared_sender_ratchet(
        &mut self,
        mut prepared: PreparedSenderRatchetOpen,
    ) -> Result<(GossipDelta, u64, Did, u32), GossipError> {
        if self.active_epoch != prepared.active_epoch
            || self.rekey_gen != prepared.expected_rekey_gen
        {
            return Err(GossipError::AuthenticationFailed);
        }

        let Some(recv_mut) = self.recv_chains.get_mut(&prepared.sender_did) else {
            return Err(GossipError::AuthenticationFailed);
        };

        let max_step = recv_mut.floor().saturating_add(MAX_RATCHET_SKIP);
        if prepared.step < recv_mut.floor()
            || prepared.step > max_step
            || recv_mut.consumed_steps().contains(&prepared.step)
        {
            return Err(GossipError::RatchetReplayOrOutOfWindow {
                step: prepared.step,
                recv_floor: recv_mut.floor(),
                max_step,
            });
        }

        if prepared.next_chain_state.is_some() {
            if recv_mut.chain_step() != prepared.expected_chain_step {
                return Err(GossipError::AuthenticationFailed);
            }
        } else if !recv_mut.skipped_keys().contains_key(&prepared.step) {
            return Err(GossipError::RatchetReplayOrOutOfWindow {
                step: prepared.step,
                recv_floor: recv_mut.floor(),
                max_step,
            });
        }

        let active_epoch = prepared.active_epoch;
        let sender_did = prepared.sender_did;
        let step = prepared.step;
        let derived_skipped = std::mem::take(&mut prepared.derived_skipped);
        let next_chain_state = prepared.next_chain_state.take();
        let delta = std::mem::replace(
            &mut prepared.delta,
            GossipDelta::CidAnnounce {
                kind: 0,
                root_epoch: None,
                cid: Cid([0u8; 32]),
                byte_len: 0,
            },
        );
        recv_mut.commit_step(step, derived_skipped, next_chain_state);
        Ok((delta, active_epoch, sender_did, step))
    }

    /// Authenticate and open a 256-byte Option A v2 per-sender forward-secret ratcheted envelope.
    ///
    /// - Extracts `(step, wire_tag, salt_16)` from the 24-byte nonce.
    /// - Scans all enrolled peers in `recv_chains` using constant-time [`ct_eq_4`] (handling
    ///   theoretical 32-bit blinded tag collisions cleanly).
    /// - Authenticates matching candidate(s) via [`BlindedGossipEnvelope::open_frame_ct`] BEFORE
    ///   mutating any ratchet state.
    /// - Commits ONLY the authenticated sender's [`RecvRatchetState`] and immediately zeroizes
    ///   the consumed step key.
    /// - Returns `(delta, active_epoch, sender_did, step)`.
    pub fn open_sender_ratcheted_envelope(
        &mut self,
        raw: &[u8],
    ) -> Result<(GossipDelta, u64, Did, u32), GossipError> {
        let prepared = self.prepare_sender_ratchet_open(raw)?;
        self.commit_prepared_sender_ratchet(prepared)
    }

    /// Seal `delta` into an exact 256-byte legacy v1 forward-secret Option A ratcheted envelope
    /// (`version = 0x01`, `nonce = encode_ratchet_nonce(step, salt)`, 12-byte AAD
    /// `epoch_step_aad_bytes(active_epoch, step)`).
    ///
    /// Immediately advances `send_chain_key = kdf_ratchet(send_chain_key)` and zeroizes
    /// the previous chain key and per-step encryption/MAC subkeys.
    pub fn seal_ratcheted_envelope(
        &mut self,
        delta: &GossipDelta,
        salt: [u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES],
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let plain = delta.encode_compact()?;
        let padded = Zeroizing::new(pad_plaintext(&plain)?);
        let step = self.send_step;
        let next_step = step
            .checked_add(1)
            .ok_or(GossipError::RatchetReplayOrOutOfWindow {
                step,
                recv_floor: self.recv_floor(),
                max_step: u32::MAX,
            })?;

        let nonce = encode_ratchet_nonce(step, salt);
        let aad = epoch_step_aad_bytes(self.active_epoch, step);
        let (enc_key, mac_key) = derive_ratchet_step_subkeys(&self.send_chain_key, step);
        let stream = Zeroizing::new(BlindedGossipEnvelope::keystream(
            &enc_key,
            BLINDED_GOSSIP_VERSION,
            &nonce,
        ));

        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
            ciphertext[i] = padded[i] ^ stream[i];
        }
        let tag = BlindedGossipEnvelope::compute_mac_with_aad(
            &mac_key,
            BLINDED_GOSSIP_VERSION,
            &nonce,
            &aad,
            &ciphertext,
        );

        let next_chain = kdf_ratchet(&self.send_chain_key);
        self.send_chain_key.zeroize();
        *self.send_chain_key = *next_chain;
        self.send_step = next_step;

        Ok(BlindedGossipEnvelope {
            version: BLINDED_GOSSIP_VERSION,
            nonce,
            ciphertext,
            tag,
        })
    }

    /// Authenticate and open a legacy 256-byte Option A v1 forward-secret ratcheted envelope.
    pub fn open_ratcheted_envelope(
        &mut self,
        raw: &[u8],
    ) -> Result<(GossipDelta, u64, u32), GossipError> {
        let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
        let step = extract_ratchet_step_from_nonce(&frame.nonce);
        let (candidate_step_key, derived_skipped, next_chain_state) =
            self.legacy_recv_state.derive_candidate_step(step)?;

        let aad = epoch_step_aad_bytes(self.active_epoch, step);
        let (enc_key, mac_key) = derive_ratchet_step_subkeys(&candidate_step_key, step);
        let delta = BlindedGossipEnvelope::open_frame_ct(&enc_key, &mac_key, &aad, raw)?;

        self.legacy_recv_state
            .commit_step(step, derived_skipped, next_chain_state);

        Ok((delta, self.active_epoch, step))
    }

    /// Apply a FIPS 203 `ML-KEM-768` post-compromise security (PCS) re-key to this key ring.
    ///
    /// Enforces strictly increasing `rekey_gen`, derives
    /// `new_epoch_root = kdf_pq_rekey(&self.rekey_chaining_key, &mlkem_shared_secret)`,
    /// re-derives fresh domain-separated sub-roots and per-sender chains, immediately zeroizes
    /// `new_epoch_root`, `mlkem_shared_secret`, previous keys, overlap keys, and skipped ratchet
    /// keys, and resets all ratchet steps/floors.
    pub fn apply_mlkem_rekey(
        &mut self,
        rekey_gen: u64,
        mut mlkem_shared_secret: [u8; 32],
    ) -> Result<(), GossipError> {
        if rekey_gen <= self.rekey_gen {
            mlkem_shared_secret.zeroize();
            return Err(GossipError::NonMonotonicRekeyGen {
                candidate_gen: rekey_gen,
                current_gen: self.rekey_gen,
            });
        }

        let new_epoch_root = kdf_pq_rekey(&self.rekey_chaining_key, &mlkem_shared_secret);
        mlkem_shared_secret.zeroize();

        let sub = derive_epoch_subroots(
            new_epoch_root,
            self.mode,
            self.local_did,
            &self.enrolled_peers,
            self.sender_keys_enabled,
        );

        if let Some(ref mut sk) = self.static_key {
            sk.zeroize();
        }
        self.epoch_tag_key.zeroize();
        self.rekey_chaining_key.zeroize();
        self.send_chain_key.zeroize();
        for entry in &mut self.overlap_keys {
            entry.zeroize();
        }
        self.overlap_keys.clear();
        for recv in self.recv_chains.values_mut() {
            recv.zeroize();
        }
        self.recv_chains.clear();
        self.legacy_recv_state.zeroize();

        self.static_key = sub.static_key;
        self.epoch_tag_key = sub.epoch_tag_key;
        self.rekey_chaining_key = sub.rekey_chaining_key;
        self.send_chain_key = sub.send_chain_key;
        self.send_step = 0;
        self.recv_chains = sub.recv_chains;
        self.legacy_recv_state = sub.legacy_recv_state;
        self.rekey_gen = rekey_gen;
        Ok(())
    }

    /// Export advanced ratcheted state for crash-safe durable checkpoints.
    ///
    /// Strictly NEVER persists unratcheted `k_0` or `epoch_root` keys: `send_chain_key` is
    /// included ONLY when `send_step > 0`, per-sender `chain_key` ONLY when `chain_step > 0`,
    /// and skipped keys strictly for `step > 0`.
    #[must_use]
    pub fn to_durable_state(&self) -> DurableGossipState {
        let mut recv_chains = BTreeMap::new();
        for (&peer_did, st) in &self.recv_chains {
            if st.chain_step > 0 || st.floor > 0 || !st.consumed_steps.is_empty() {
                let skipped_keys = st
                    .skipped_keys
                    .iter()
                    .filter(|&(&step, _)| step > 0)
                    .map(|(&step, key)| (step, **key))
                    .collect();
                recv_chains.insert(
                    peer_did,
                    DurableRecvRatchetState {
                        chain_key: (st.chain_step > 0).then(|| *st.chain_key),
                        chain_step: st.chain_step,
                        floor: st.floor,
                        consumed_steps: st.consumed_steps.clone(),
                        skipped_keys,
                    },
                );
            }
        }
        DurableGossipState {
            mode: self.mode,
            active_epoch: self.active_epoch,
            rekey_gen: self.rekey_gen,
            send_chain_key: (self.send_step > 0).then(|| *self.send_chain_key),
            send_step: self.send_step,
            recv_chains,
        }
    }

    /// Monotonically restore advanced ratcheted state from a durable checkpoint snapshot.
    pub fn restore_durable_state(&mut self, durable: &DurableGossipState) {
        if durable.active_epoch != self.active_epoch || durable.rekey_gen != self.rekey_gen {
            return;
        }
        if durable.send_step > self.send_step
            && let Some(k) = durable.send_chain_key
        {
            self.send_chain_key.zeroize();
            *self.send_chain_key = k;
            self.send_step = durable.send_step;
        }
        for (&peer_did, d_state) in &durable.recv_chains {
            if let Some(recv) = self.recv_chains.get_mut(&peer_did) {
                if d_state.chain_step > recv.chain_step
                    && let Some(k) = d_state.chain_key
                {
                    recv.chain_key.zeroize();
                    *recv.chain_key = k;
                    recv.chain_step = d_state.chain_step;
                }
                if d_state.floor > recv.floor {
                    recv.floor = d_state.floor;
                }
                for &s in &d_state.consumed_steps {
                    if s >= recv.floor {
                        recv.consumed_steps.insert(s);
                    }
                }
                while recv.consumed_steps.remove(&recv.floor) {
                    recv.floor = recv.floor.saturating_add(1);
                }
                for (&s, &k) in &d_state.skipped_keys {
                    if s > 0
                        && s >= recv.floor
                        && s < recv.chain_step
                        && !recv.consumed_steps.contains(&s)
                    {
                        recv.skipped_keys.insert(s, Zeroizing::new(k));
                    }
                }
                recv.prune_below_floor();
            }
        }
    }

    /// Replay a persisted `ConsumeRatchetStep { sender, step }` journal entry on reboot,
    /// advancing the sender's receive chain past `step` and zeroizing all consumed/intermediate `k_0` keys.
    pub fn replay_consumed_ratchet_step(&mut self, sender: Did, step: u32) {
        let Some(recv) = self.recv_chains.get_mut(&sender) else {
            return;
        };
        if step < recv.floor || recv.consumed_steps.contains(&step) {
            return;
        }
        if step >= recv.chain_step {
            let mut cur = Zeroizing::new(*recv.chain_key);
            for s in recv.chain_step..step {
                if s > 0 && s >= recv.floor && !recv.consumed_steps.contains(&s) {
                    recv.skipped_keys.insert(s, Zeroizing::new(*cur));
                }
                let next = kdf_ratchet(&cur);
                *cur = *next;
            }
            let next_after = kdf_ratchet(&cur);
            recv.chain_key.zeroize();
            *recv.chain_key = *next_after;
            recv.chain_step = step.saturating_add(1);
        } else if let Some(mut k) = recv.skipped_keys.remove(&step) {
            k.zeroize();
        }
        recv.consumed_steps.insert(step);
        while recv.consumed_steps.remove(&recv.floor) {
            recv.floor = recv.floor.saturating_add(1);
        }
        recv.prune_below_floor();
    }

    /// Authenticate and decrypt `raw` using ONLY non-expired pre-rotation overlap keys
    /// (skipping any static active key — used directly in `GossipKeyMode::RatchetStrict`).
    pub fn open_overlap_envelope(
        &self,
        raw: &[u8],
        current_checkpoint_epoch: u64,
    ) -> Result<(GossipDelta, u64, bool), GossipError> {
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

    /// Authenticate and decrypt `raw` using `(active_epoch, static_key)` (only when in
    /// `GossipKeyMode::StaticCompat`) or a non-expired pre-rotation `(entry.root_epoch, entry.key)`
    /// overlap entry. Returns `(delta, matched_root_epoch, used_overlap_key)`.
    pub fn open_envelope(
        &self,
        raw: &[u8],
        current_checkpoint_epoch: u64,
    ) -> Result<(GossipDelta, u64, bool), GossipError> {
        // 1. Try current domain-separated static sub-root ONLY in StaticCompat mode.
        if let Some(ref static_key) = self.static_key {
            match BlindedGossipEnvelope::open(static_key, self.active_epoch, raw) {
                Ok(delta) => return Ok((delta, self.active_epoch, false)),
                Err(GossipError::AuthenticationFailed) => {}
                Err(other) => return Err(other),
            }
        }

        // 2. Try non-expired pre-rotation entries in the bounded overlap ring.
        self.open_overlap_envelope(raw, current_checkpoint_epoch)
    }
}

/// Returns `true` iff `kind` identifies a root-scoped `0x06 CidAnnounce` artifact
/// (`RootFault`, `RecoveryVeto`, `RootManifest`, or `GossipRekey`) subject to strict
/// pre-rotation overlap bounds.
#[must_use]
const fn is_root_scoped_cid_announce_kind(kind: u8) -> bool {
    matches!(
        kind,
        CID_ANNOUNCE_KIND_ROOT_FAULT
            | CID_ANNOUNCE_KIND_RECOVERY_VETO
            | CID_ANNOUNCE_KIND_ROOT_MANIFEST
            | CID_ANNOUNCE_KIND_GOSSIP_REKEY
    )
}

#[cfg(feature = "pq-mldsa")]
mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 32 bytes"))
    }
}

#[cfg(feature = "pq-mldsa")]
mod serde_bytes_16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 16], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 16 bytes"))
    }
}

/// FIPS 203 `ML-KEM-768` keypair for post-compromise security (PCS) gossip re-keying.
///
/// Stores the canonical 64-byte FIPS 203 decapsulation seed and cached 1184-byte encapsulation
/// (public) key, zeroizing the seed on drop via `ZeroizeOnDrop`.
#[cfg(feature = "pq-mldsa")]
pub struct GossipKemKeypair {
    did: Did,
    seed: [u8; MLKEM768_SEED_BYTES],
    encap_key_bytes: Vec<u8>,
}

#[cfg(feature = "pq-mldsa")]
impl std::fmt::Debug for GossipKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipKemKeypair")
            .field("did", &self.did)
            .field("encap_key_len", &self.encap_key_bytes.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "pq-mldsa")]
impl Zeroize for GossipKemKeypair {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

#[cfg(feature = "pq-mldsa")]
impl Drop for GossipKemKeypair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "pq-mldsa")]
impl ZeroizeOnDrop for GossipKemKeypair {}

#[cfg(feature = "pq-mldsa")]
impl GossipKemKeypair {
    /// Construct a deterministic `ML-KEM-768` keypair from a 64-byte FIPS 203 seed.
    #[must_use]
    pub fn from_seed(did: Did, seed: [u8; MLKEM768_SEED_BYTES]) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed));
        let ek_bytes = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        debug_assert_eq!(ek_bytes.len(), MLKEM768_ENCAP_KEY_BYTES);
        Self {
            did,
            seed,
            encap_key_bytes: ek_bytes,
        }
    }

    /// Derive a deterministic `ML-KEM-768` keypair from `(did, seed)` via BLAKE3 XOF.
    #[must_use]
    pub fn from_u64_seed(did: Did, seed: u64) -> Self {
        let mut xof = blake3::Hasher::new_derive_key(DOMAIN_GOSSIP_PQ_REKEY_SEED);
        xof.update(&did.to_le_bytes());
        xof.update(&seed.to_le_bytes());
        let mut raw_seed = Zeroizing::new([0u8; MLKEM768_SEED_BYTES]);
        xof.finalize_xof().fill(&mut *raw_seed);
        Self::from_seed(did, *raw_seed)
    }

    #[must_use]
    pub const fn did(&self) -> Did {
        self.did
    }

    /// Return the 1,184-byte FIPS 203 `ML-KEM-768` encapsulation (public) key.
    #[must_use]
    pub fn encapsulation_key_bytes(&self) -> &[u8] {
        &self.encap_key_bytes
    }

    /// Encapsulate a fresh 32-byte shared secret to a recipient's 1,184-byte `ML-KEM-768`
    /// encapsulation key using caller-supplied 32-byte randomness `entropy`.
    pub fn encapsulate_to(
        encap_key_bytes: &[u8],
        entropy: [u8; 32],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; MLKEM768_SHARED_SECRET_BYTES]>), GossipError> {
        let entropy = Zeroizing::new(entropy);
        let ek_arr = Key::<EncapsulationKey<MlKem768>>::try_from(encap_key_bytes).map_err(|_| {
            GossipError::PqRekey(format!(
                "invalid ML-KEM-768 encapsulation key length {} (expected {MLKEM768_ENCAP_KEY_BYTES})",
                encap_key_bytes.len()
            ))
        })?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| {
            GossipError::PqRekey("ML-KEM-768 encapsulation key validation failed".to_owned())
        })?;
        let m = B32::from(*entropy);
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let mut shared = Zeroizing::new([0u8; MLKEM768_SHARED_SECRET_BYTES]);
        shared.copy_from_slice(ss.as_slice());
        Ok((ct.as_slice().to_vec(), shared))
    }

    /// Decapsulate a 1,088-byte FIPS 203 `ML-KEM-768` ciphertext to recover the 32-byte shared secret.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; MLKEM768_SHARED_SECRET_BYTES]>, GossipError> {
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| {
            GossipError::PqRekey(format!(
                "invalid ML-KEM-768 ciphertext length {} (expected {MLKEM768_CIPHERTEXT_BYTES})",
                ciphertext.len()
            ))
        })?;
        let seed_copy = Zeroizing::new(self.seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed_copy));
        let ss = dk.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; MLKEM768_SHARED_SECRET_BYTES]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// Per-recipient FIPS 203 `ML-KEM-768` key encapsulation entry inside a [`GossipRekeyBundle`].
#[cfg(feature = "pq-mldsa")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipRekeyRecipient {
    pub did: Did,
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes_32")]
    pub wrapped_secret: [u8; 32],
    #[serde(with = "serde_bytes_16")]
    pub wrap_tag: [u8; 16],
}

/// Signed post-compromise security (PCS) gossip re-key bundle carrying per-recipient
/// FIPS 203 `ML-KEM-768` ciphertexts (`1,088 B` each) distributed out-of-band via
/// `0x06 CidAnnounce` (`kind = CID_ANNOUNCE_KIND_GOSSIP_REKEY = 7`) + `DAEMON_ARTIFACT_ALPN`.
#[cfg(feature = "pq-mldsa")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipRekeyBundle {
    pub rekey_gen: u64,
    pub root_epoch: u64,
    pub issuer: Did,
    pub recipients: Vec<GossipRekeyRecipient>,
    pub signature: SignatureMaterial,
}

#[cfg(feature = "pq-mldsa")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GossipRekeySignable<'a> {
    rekey_gen: u64,
    root_epoch: u64,
    issuer: Did,
    recipients: &'a [GossipRekeyRecipient],
}

#[cfg(feature = "pq-mldsa")]
fn wrap_rekey_secret(
    kem_ss: &[u8; 32],
    group_secret: &[u8; 32],
    rekey_gen: u64,
    root_epoch: u64,
    did: Did,
    kem_ciphertext: &[u8],
) -> ([u8; 32], [u8; 16]) {
    let enc_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_PQ_REKEY_WRAP_ENC, kem_ss));
    let mac_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_PQ_REKEY_WRAP_MAC, kem_ss));
    let mut xof = blake3::Hasher::new_keyed(&enc_key);
    xof.update(&rekey_gen.to_le_bytes());
    xof.update(&root_epoch.to_le_bytes());
    xof.update(&did.to_le_bytes());
    let mut mask = Zeroizing::new([0u8; 32]);
    xof.finalize_xof().fill(&mut *mask);
    let mut wrapped = [0u8; 32];
    for i in 0..32 {
        wrapped[i] = group_secret[i] ^ mask[i];
    }

    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(&rekey_gen.to_le_bytes());
    mac.update(&root_epoch.to_le_bytes());
    mac.update(&did.to_le_bytes());
    mac.update(kem_ciphertext);
    mac.update(&wrapped);
    let digest = mac.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    (wrapped, tag)
}

#[cfg(feature = "pq-mldsa")]
fn unwrap_rekey_secret(
    kem_ss: &[u8; 32],
    wrapped: &[u8; 32],
    tag: &[u8; 16],
    rekey_gen: u64,
    root_epoch: u64,
    did: Did,
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, GossipError> {
    let enc_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_PQ_REKEY_WRAP_ENC, kem_ss));
    let mac_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_PQ_REKEY_WRAP_MAC, kem_ss));

    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(&rekey_gen.to_le_bytes());
    mac.update(&root_epoch.to_le_bytes());
    mac.update(&did.to_le_bytes());
    mac.update(kem_ciphertext);
    mac.update(wrapped);
    let digest = mac.finalize();
    let mut expected_tag = [0u8; 16];
    expected_tag.copy_from_slice(&digest.as_bytes()[..16]);
    if !ct_eq_16(&expected_tag, tag) {
        return Err(GossipError::AuthenticationFailed);
    }

    let mut xof = blake3::Hasher::new_keyed(&enc_key);
    xof.update(&rekey_gen.to_le_bytes());
    xof.update(&root_epoch.to_le_bytes());
    xof.update(&did.to_le_bytes());
    let mut mask = Zeroizing::new([0u8; 32]);
    xof.finalize_xof().fill(&mut *mask);
    let mut group_secret = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        group_secret[i] = wrapped[i] ^ mask[i];
    }
    Ok(group_secret)
}

#[cfg(feature = "pq-mldsa")]
impl GossipRekeyBundle {
    fn build_recipients(
        issuer_did: Did,
        rekey_gen: u64,
        root_epoch: u64,
        recipient_keys: &[(Did, &[u8])],
        seed_entropy: [u8; 32],
    ) -> Result<(Vec<GossipRekeyRecipient>, Zeroizing<[u8; 32]>), GossipError> {
        let seed_entropy = Zeroizing::new(seed_entropy);
        if rekey_gen == 0 {
            return Err(GossipError::NonMonotonicRekeyGen {
                candidate_gen: 0,
                current_gen: 0,
            });
        }
        if recipient_keys.is_empty() {
            return Err(GossipError::PqRekey(
                "GossipRekeyBundle requires at least one recipient".to_owned(),
            ));
        }

        let mut group_hasher = blake3::Hasher::new_derive_key(DOMAIN_GOSSIP_PQ_REKEY);
        group_hasher.update(&*seed_entropy);
        group_hasher.update(&rekey_gen.to_le_bytes());
        group_hasher.update(&root_epoch.to_le_bytes());
        group_hasher.update(&issuer_did.to_le_bytes());
        let group_secret = Zeroizing::new(*group_hasher.finalize().as_bytes());

        let mut seen = BTreeSet::new();
        let mut recipients = Vec::with_capacity(recipient_keys.len());
        for (idx, &(did, ek_bytes)) in recipient_keys.iter().enumerate() {
            if !seen.insert(did) {
                return Err(GossipError::PqRekey(format!(
                    "duplicate recipient DID {did} in GossipRekeyBundle"
                )));
            }
            let mut m_hasher = blake3::Hasher::new_derive_key(DOMAIN_GOSSIP_PQ_REKEY_SEED);
            m_hasher.update(&*seed_entropy);
            m_hasher.update(&rekey_gen.to_le_bytes());
            m_hasher.update(&did.to_le_bytes());
            m_hasher.update(&(idx as u64).to_le_bytes());
            let mut m = Zeroizing::new([0u8; 32]);
            m.copy_from_slice(m_hasher.finalize().as_bytes());

            let (kem_ciphertext, kem_ss) = GossipKemKeypair::encapsulate_to(ek_bytes, *m)?;
            let (wrapped_secret, wrap_tag) = wrap_rekey_secret(
                &kem_ss,
                &group_secret,
                rekey_gen,
                root_epoch,
                did,
                &kem_ciphertext,
            );
            recipients.push(GossipRekeyRecipient {
                did,
                kem_ciphertext,
                wrapped_secret,
                wrap_tag,
            });
        }
        Ok((recipients, group_secret))
    }

    /// Create and sign a [`GossipRekeyBundle`] using `issuer`'s `AgileKeypair`, encapsulating
    /// a fresh 32-byte group rekey secret to every `(did, mlkem768_encap_key)` in `recipient_keys`.
    pub fn seal_and_sign(
        issuer: &AgileKeypair,
        rekey_gen: u64,
        root_epoch: u64,
        recipient_keys: &[(Did, &[u8])],
        seed_entropy: [u8; 32],
    ) -> Result<(Self, Zeroizing<[u8; 32]>), GossipError> {
        let (recipients, group_secret) = Self::build_recipients(
            issuer.did(),
            rekey_gen,
            root_epoch,
            recipient_keys,
            seed_entropy,
        )?;
        let signable = GossipRekeySignable {
            rekey_gen,
            root_epoch,
            issuer: issuer.did(),
            recipients: &recipients,
        };
        let body_cbor = to_dag_cbor(&signable)?;
        let signature = issuer.sign_raw(DOMAIN_GOSSIP_PQ_REKEY.as_bytes(), &body_cbor)?;
        Ok((
            Self {
                rekey_gen,
                root_epoch,
                issuer: issuer.did(),
                recipients,
                signature,
            },
            group_secret,
        ))
    }

    /// Create and sign a [`GossipRekeyBundle`] via any [`SignerBackend`] (including hardware enclaves).
    pub fn seal_and_sign_with_backend(
        signer: &dyn SignerBackend,
        rekey_gen: u64,
        root_epoch: u64,
        recipient_keys: &[(Did, &[u8])],
        seed_entropy: [u8; 32],
    ) -> Result<(Self, Zeroizing<[u8; 32]>), GossipError> {
        let (recipients, group_secret) = Self::build_recipients(
            signer.did(),
            rekey_gen,
            root_epoch,
            recipient_keys,
            seed_entropy,
        )?;
        let signable = GossipRekeySignable {
            rekey_gen,
            root_epoch,
            issuer: signer.did(),
            recipients: &recipients,
        };
        let body_cbor = to_dag_cbor(&signable)?;
        let signature = signer.sign_raw(DOMAIN_GOSSIP_PQ_REKEY.as_bytes(), &body_cbor)?;
        Ok((
            Self {
                rekey_gen,
                root_epoch,
                issuer: signer.did(),
                recipients,
                signature,
            },
            group_secret,
        ))
    }

    /// Verify structural invariants (`rekey_gen > 0`, non-empty unique recipients, exact `1,088 B`
    /// ML-KEM-768 ciphertexts) and agile signature against `registry`.
    pub fn verify_with_registry(&self, registry: &KeyRegistry) -> Result<(), GossipError> {
        if self.rekey_gen == 0 {
            return Err(GossipError::NonMonotonicRekeyGen {
                candidate_gen: 0,
                current_gen: 0,
            });
        }
        if self.recipients.is_empty() {
            return Err(GossipError::PqRekey(
                "GossipRekeyBundle contains zero recipients".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        for r in &self.recipients {
            if !seen.insert(r.did) {
                return Err(GossipError::PqRekey(format!(
                    "duplicate recipient DID {} in GossipRekeyBundle",
                    r.did
                )));
            }
            if r.kem_ciphertext.len() != MLKEM768_CIPHERTEXT_BYTES {
                return Err(GossipError::PqRekey(format!(
                    "recipient {} has invalid ML-KEM-768 ciphertext length {} (expected {MLKEM768_CIPHERTEXT_BYTES})",
                    r.did,
                    r.kem_ciphertext.len()
                )));
            }
        }
        let pk = registry
            .get_agile(self.issuer)
            .ok_or(CryptoError::UnknownSigner(self.issuer))?;
        let signable = GossipRekeySignable {
            rekey_gen: self.rekey_gen,
            root_epoch: self.root_epoch,
            issuer: self.issuer,
            recipients: &self.recipients,
        };
        let body_cbor = to_dag_cbor(&signable)?;
        verify_agile_raw(
            pk,
            DOMAIN_GOSSIP_PQ_REKEY.as_bytes(),
            &body_cbor,
            &self.signature,
        )?;
        Ok(())
    }

    /// Decapsulate the shared 32-byte group rekey secret addressed to `kem_keypair.did()`.
    pub fn decapsulate_for(
        &self,
        kem_keypair: &GossipKemKeypair,
    ) -> Result<Zeroizing<[u8; 32]>, GossipError> {
        let recipient = self
            .recipients
            .iter()
            .find(|r| r.did == kem_keypair.did())
            .ok_or_else(|| {
                GossipError::PqRekey(format!(
                    "GossipRekeyBundle has no recipient entry for DID {}",
                    kem_keypair.did()
                ))
            })?;
        let kem_ss = kem_keypair.decapsulate(&recipient.kem_ciphertext)?;
        unwrap_rekey_secret(
            &kem_ss,
            &recipient.wrapped_secret,
            &recipient.wrap_tag,
            self.rekey_gen,
            self.root_epoch,
            recipient.did,
            &recipient.kem_ciphertext,
        )
    }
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
    fn derive_subkeys(mesh_gossip_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let enc_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_ENC, mesh_gossip_key));
        let mac_key = Zeroizing::new(blake3::derive_key(DOMAIN_GOSSIP_MAC, mesh_gossip_key));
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

    fn compute_mac_with_aad(
        mac_key: &[u8; 32],
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let mut hasher = blake3::Hasher::new_keyed(mac_key);
        hasher.update(&[version]);
        hasher.update(nonce);
        hasher.update(aad);
        hasher.update(ciphertext);
        let digest = hasher.finalize();
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        tag.copy_from_slice(&digest.as_bytes()[..BLINDED_GOSSIP_TAG_BYTES]);
        tag
    }

    fn compute_mac(
        mac_key: &[u8; 32],
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        sealed_root_epoch: u64,
        ciphertext: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let aad = epoch_aad_bytes(sealed_root_epoch);
        Self::compute_mac_with_aad(mac_key, version, nonce, &aad, ciphertext)
    }

    /// Constant-time authenticated open over an arbitrary AAD (`8 B` epoch AAD or `12 B`
    /// `(epoch, step)` ratchet AAD).
    ///
    /// Executes MAC verification, stream decryption, and the full 214-byte branchless
    /// `unpad_plaintext` scan unconditionally before branching on `mac_ok`, ensuring
    /// invalid-MAC and valid-MAC/invalid-pad rejection paths execute identical work and
    /// zeroizing all temporary keystream/plaintext buffers on every path.
    fn open_frame_ct(
        enc_key: &[u8; 32],
        mac_key: &[u8; 32],
        aad: &[u8],
        raw: &[u8],
    ) -> Result<GossipDelta, GossipError> {
        let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
        let expected_tag = Self::compute_mac_with_aad(
            mac_key,
            frame.version,
            &frame.nonce,
            aad,
            &frame.ciphertext,
        );
        let mac_ok = ct_eq_16(&expected_tag, &frame.tag);

        let stream = Zeroizing::new(Self::keystream(enc_key, frame.version, &frame.nonce));
        let mut padded = Zeroizing::new([0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES]);
        for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
            padded[i] = frame.ciphertext[i] ^ stream[i];
        }

        // Branchlessly ensure `unpad_plaintext` always scans all 214 positions even if
        // a tampered frame decrypts to `len == 0` or `len > 214`.
        let raw_len = padded[0];
        let len_invalid = Choice::from(u8::from(
            raw_len == 0 || usize::from(raw_len) > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
        ));
        padded[0] = u8::conditional_select(&raw_len, &1u8, len_invalid);
        let unpad_res = unpad_plaintext(&padded);

        // Combine MAC, length, and padding validity into a single constant-time choice and
        // return a unified zero-allocation `AuthenticationFailed` error to prevent both
        // padding-oracle error distinction and heap-allocation timing side channels.
        let valid = Choice::from(u8::from(mac_ok))
            & !len_invalid
            & Choice::from(u8::from(unpad_res.is_ok()));
        if !bool::from(valid) {
            return Err(GossipError::AuthenticationFailed);
        }
        let Ok(plain) = unpad_res else {
            return Err(GossipError::AuthenticationFailed);
        };
        GossipDelta::decode_compact(plain)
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
    /// time, decrypt the 215-byte padded block, validate canonical zero padding branchlessly,
    /// and decode the inner `GossipDelta`.
    pub fn open(
        mesh_gossip_key: &[u8; 32],
        expected_root_epoch: u64,
        raw: &[u8],
    ) -> Result<GossipDelta, GossipError> {
        let (enc_key, mac_key) = Self::derive_subkeys(mesh_gossip_key);
        let aad = epoch_aad_bytes(expected_root_epoch);
        Self::open_frame_ct(&enc_key, &mac_key, &aad, raw)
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
    pub applied_gossip_rekeys: u64,
    pub ratcheted_decryptions: u64,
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
    #[cfg(feature = "pq-mldsa")]
    kem_keypair: Arc<RwLock<Option<GossipKemKeypair>>>,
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
        Self::subscribe_and_spawn_with_store(
            gossip,
            endpoint,
            topic_id,
            bootstrap,
            local_endpoint_id,
            key_ring,
            state,
            registry,
            rotation_ledger,
            root_ledger,
            cache,
            revoked_full_cids,
            artifact_store,
            None,
        )
        .await
    }

    /// Subscribe to `topic_id` and spawn the gossip ingestion worker with optional crash-safe
    /// [`DurableNodeStore`] journaling on every accepted security-state mutation.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_and_spawn_with_store(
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
        durable_store: Option<Arc<Mutex<DurableNodeStore>>>,
    ) -> Result<Self, GossipError> {
        Self::subscribe_and_spawn_with_store_and_pool(
            gossip,
            endpoint,
            topic_id,
            bootstrap,
            local_endpoint_id,
            key_ring,
            state,
            registry,
            rotation_ledger,
            root_ledger,
            cache,
            revoked_full_cids,
            artifact_store,
            durable_store,
            None,
        )
        .await
    }

    /// Subscribe to `topic_id` and spawn the gossip ingestion worker with optional crash-safe
    /// [`DurableNodeStore`] journaling (offloaded via [`AsyncJournalFlusher`]) and optional
    /// [`crate::pool::QuicConnectionPool`] for pooled `DAEMON_ARTIFACT_ALPN` fetches.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_and_spawn_with_store_and_pool(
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
        durable_store: Option<Arc<Mutex<DurableNodeStore>>>,
        connection_pool: Option<Arc<crate::pool::QuicConnectionPool>>,
    ) -> Result<Self, GossipError> {
        let topic = gossip
            .subscribe(topic_id, bootstrap)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))?;
        let (sender, mut receiver) = topic.split();
        let metrics = Arc::new(RwLock::new(GossipMetrics::default()));
        let (version_tx, version_rx) = watch::channel(0u64);
        #[cfg(feature = "pq-mldsa")]
        let kem_keypair: Arc<RwLock<Option<GossipKemKeypair>>> = Arc::new(RwLock::new(None));

        let initial_key = key_ring
            .read()
            .map(|kr| kr.nonce_key_material())
            .unwrap_or_else(|_| Zeroizing::new([0u8; 32]));
        let mut nonce_material = Zeroizing::new(Vec::with_capacity(80));
        nonce_material.extend_from_slice(&*initial_key);
        nonce_material.extend_from_slice(local_endpoint_id.as_bytes());
        let boot_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        nonce_material.extend_from_slice(&boot_nanos.to_le_bytes());
        let nonce_seed = blake3::derive_key(DOMAIN_GOSSIP_NONCE, &nonce_material);

        let metrics_bg = Arc::clone(&metrics);
        let key_ring_bg = Arc::clone(&key_ring);
        #[cfg(feature = "pq-mldsa")]
        let kem_keypair_bg = Arc::clone(&kem_keypair);
        let journal_flusher = durable_store.map(AsyncJournalFlusher::spawn);
        let connection_pool_bg = connection_pool;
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

                        // Step 1: Read current_checkpoint_epoch, then verify fixed 256 B envelope
                        // MAC & decrypt under a shared read lock BEFORE acquiring ANY write lock!
                        let current_cp = match state.read() {
                            Ok(st) => st.current_checkpoint_epoch,
                            Err(_) => continue,
                        };

                        enum ReadOpenOutcome {
                            Opened(GossipDelta, u64, bool),
                            PreparedSender(PreparedSenderRatchetOpen),
                            LegacyRatchetCandidate(GossipKeyRing),
                            Rejected(GossipError),
                        }

                        let (mut active_epoch, read_outcome) = {
                            let kr = match key_ring_bg.read() {
                                Ok(kr) => kr,
                                Err(_) => continue,
                            };
                            let active_epoch = kr.active_epoch();
                            let open_static_or_overlap = match kr.mode() {
                                GossipKeyMode::StaticCompat => {
                                    kr.open_envelope(&msg.content, current_cp)
                                }
                                // In RatchetStrict mode, skip static active_key decryption completely;
                                // check only non-expired pre-rotation overlap keys (if any), then ratchet.
                                GossipKeyMode::RatchetStrict => {
                                    kr.open_overlap_envelope(&msg.content, current_cp)
                                }
                            };
                            let outcome = match open_static_or_overlap {
                                Ok((d, matched_epoch, overlap)) => {
                                    ReadOpenOutcome::Opened(d, matched_epoch, overlap)
                                }
                                Err(GossipError::AuthenticationFailed) => {
                                    if kr.sender_keys_enabled() {
                                        match kr.prepare_sender_ratchet_open(&msg.content) {
                                            Ok(prepared) => {
                                                ReadOpenOutcome::PreparedSender(prepared)
                                            }
                                            Err(err) => ReadOpenOutcome::Rejected(err),
                                        }
                                    } else {
                                        ReadOpenOutcome::LegacyRatchetCandidate(kr.clone())
                                    }
                                }
                                Err(err) => ReadOpenOutcome::Rejected(err),
                            };
                            (active_epoch, outcome)
                        };

                        let mut journal_entries: Vec<DurableJournalEntry> = Vec::new();
                        let (delta, matched_epoch, used_overlap, used_ratchet) = match read_outcome
                        {
                            ReadOpenOutcome::Opened(d, matched_epoch, overlap) => {
                                (d, matched_epoch, overlap, false)
                            }
                            ReadOpenOutcome::PreparedSender(prepared) => {
                                // Single-pass commit without decrypting a second time (retry via
                                // `open_sender_ratcheted_envelope` ONLY if concurrent mutation raced).
                                let committed = key_ring_bg
                                    .write()
                                    .map_err(|_| GossipError::AuthenticationFailed)
                                    .and_then(|mut kr| {
                                        match kr.commit_prepared_sender_ratchet(prepared) {
                                            Ok(ok) => Ok(ok),
                                            Err(GossipError::AuthenticationFailed) => {
                                                kr.open_sender_ratcheted_envelope(&msg.content)
                                            }
                                            Err(err) => Err(err),
                                        }
                                    });
                                match committed {
                                    Ok((d, ep, sender_did, step)) => {
                                        active_epoch = ep;
                                        journal_entries.push(
                                            DurableJournalEntry::ConsumeRatchetStep {
                                                sender: sender_did,
                                                step,
                                            },
                                        );
                                        (d, ep, false, true)
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "rejected per-sender ratcheted blinded gossip envelope");
                                        if let Ok(mut m) = metrics_bg.write() {
                                            m.rejected_invalid_messages =
                                                m.rejected_invalid_messages.saturating_add(1);
                                        }
                                        version = version.saturating_add(1);
                                        let _ = version_tx.send(version);
                                        continue;
                                    }
                                }
                            }
                            ReadOpenOutcome::LegacyRatchetCandidate(mut key_ring_snap) => {
                                match key_ring_snap.open_ratcheted_envelope(&msg.content) {
                                    Ok(_) => {
                                        let committed = key_ring_bg
                                            .write()
                                            .map_err(|_| GossipError::AuthenticationFailed)
                                            .and_then(|mut kr| {
                                                kr.open_ratcheted_envelope(&msg.content)
                                            });
                                        match committed {
                                            Ok((d, ep, _step)) => {
                                                active_epoch = ep;
                                                (d, ep, false, true)
                                            }
                                            Err(err) => {
                                                warn!(error = %err, "rejected ratcheted blinded gossip envelope");
                                                if let Ok(mut m) = metrics_bg.write() {
                                                    m.rejected_invalid_messages = m
                                                        .rejected_invalid_messages
                                                        .saturating_add(1);
                                                }
                                                version = version.saturating_add(1);
                                                let _ = version_tx.send(version);
                                                continue;
                                            }
                                        }
                                    }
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
                                }
                            }
                            ReadOpenOutcome::Rejected(err) => {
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
                        if used_ratchet && let Ok(mut m) = metrics_bg.write() {
                            m.ratcheted_decryptions = m.ratcheted_decryptions.saturating_add(1);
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
                            #[cfg(feature = "pq-mldsa")]
                            CidAnnounceGossipRekey,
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
                                            journal_entries
                                                .push(DurableJournalEntry::AddRevocation(full_cid));
                                        }
                                        if let Some(target_did) = rev.body.target_did {
                                            journal_entries.push(
                                                DurableJournalEntry::AddRevokedDid(target_did),
                                            );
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
                                            journal_entries.push(
                                                DurableJournalEntry::QuarantineDid(
                                                    fault.body.evidence.actor,
                                                ),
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
                                    Ok(RotationOutcome::Applied { did, seq, .. }) => {
                                        journal_entries.push(
                                            DurableJournalEntry::AdvanceKeyRotation { did, seq },
                                        );
                                        Ok(AppliedKind::Rotation)
                                    }
                                    Ok(RotationOutcome::EquivocationQuarantined {
                                        did, ..
                                    }) => {
                                        journal_entries
                                            .push(DurableJournalEntry::QuarantineDid(did));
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
                                    let fetch_res = if let Some(ref pool) = connection_pool_bg {
                                        fetch_artifact_over_quic_pooled(
                                            &endpoint,
                                            pool,
                                            EndpointAddr::from(msg.delivered_from),
                                            kind,
                                            cid,
                                            byte_len,
                                            Duration::from_secs(3),
                                        )
                                        .await
                                    } else {
                                        fetch_artifact_over_quic(
                                            &endpoint,
                                            EndpointAddr::from(msg.delivered_from),
                                            kind,
                                            cid,
                                            byte_len,
                                            Duration::from_secs(3),
                                        )
                                        .await
                                    };
                                    match fetch_res {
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
                                                                    journal_entries.push(
                                                                        DurableJournalEntry::AddRevocation(full_cid),
                                                                    );
                                                                }
                                                                if let Some(target_did) =
                                                                    rev.body.target_did
                                                                {
                                                                    journal_entries.push(
                                                                        DurableJournalEntry::AddRevokedDid(target_did),
                                                                    );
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
                                                                    journal_entries.push(
                                                                        DurableJournalEntry::QuarantineDid(
                                                                            fault.body.evidence.actor,
                                                                        ),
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
                                                            Ok(RotationOutcome::Applied {
                                                                did,
                                                                seq,
                                                                ..
                                                            }) => {
                                                                journal_entries.push(
                                                                    DurableJournalEntry::AdvanceKeyRotation {
                                                                        did,
                                                                        seq,
                                                                    },
                                                                );
                                                                Ok(AppliedKind::CidAnnounceOther)
                                                            }
                                                            Ok(
                                                                RotationOutcome::EquivocationQuarantined {
                                                                    did,
                                                                    ..
                                                                },
                                                            ) => {
                                                                journal_entries.push(
                                                                    DurableJournalEntry::QuarantineDid(did),
                                                                );
                                                                Ok(AppliedKind::CidAnnounceOther)
                                                            }
                                                            Ok(RotationOutcome::Duplicate { .. }) => {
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
                                                #[cfg(feature = "pq-mldsa")]
                                                CID_ANNOUNCE_KIND_GOSSIP_REKEY => {
                                                    match from_dag_cbor::<GossipRekeyBundle>(&raw) {
                                                        Ok(bundle) => {
                                                            if let Err(err) =
                                                                validate_cid_announce_root_epoch(
                                                                    announced_root_epoch,
                                                                    bundle.root_epoch,
                                                                    used_overlap,
                                                                    matched_epoch,
                                                                    active_epoch,
                                                                )
                                                            {
                                                                Err(err.to_string())
                                                            } else if used_overlap
                                                                || bundle.root_epoch != active_epoch
                                                            {
                                                                Err(format!(
                                                                    "gossip rekey bundle root_epoch {} does not match active epoch {active_epoch}",
                                                                    bundle.root_epoch
                                                                ))
                                                            } else {
                                                                let issuer_blocked = state
                                                                    .read()
                                                                    .map(|st| {
                                                                        st.revoked_dids.contains(
                                                                            &bundle.issuer,
                                                                        ) || st
                                                                            .equivocators
                                                                            .contains(
                                                                                &bundle.issuer,
                                                                            )
                                                                    })
                                                                    .unwrap_or(true);
                                                                if issuer_blocked {
                                                                    Err(format!(
                                                                        "gossip rekey issuer {} is revoked or quarantined",
                                                                        bundle.issuer
                                                                    ))
                                                                } else {
                                                                    match bundle
                                                                        .verify_with_registry(
                                                                            &reg_snapshot,
                                                                        ) {
                                                                        Ok(()) => {
                                                                            let decap_res =
                                                                                kem_keypair_bg
                                                                                    .read()
                                                                                    .map_err(|_| {
                                                                                        GossipError::PqRekey(
                                                                                            "kem_keypair lock poisoned"
                                                                                                .to_owned(),
                                                                                        )
                                                                                    })
                                                                                    .and_then(|guard| {
                                                                                        let kp = guard
                                                                                            .as_ref()
                                                                                            .ok_or_else(|| {
                                                                                                GossipError::PqRekey(
                                                                                                    "no local GossipKemKeypair configured"
                                                                                                        .to_owned(),
                                                                                                )
                                                                                            })?;
                                                                                        bundle.decapsulate_for(kp)
                                                                                    });
                                                                            match decap_res {
                                                                                Ok(shared_secret) => {
                                                                                    match key_ring_bg.write() {
                                                                                        Ok(mut kr) => {
                                                                                            match kr.apply_mlkem_rekey(
                                                                                                bundle.rekey_gen,
                                                                                                *shared_secret,
                                                                                            ) {
                                                                                                Ok(()) => Ok(AppliedKind::CidAnnounceGossipRekey),
                                                                                                Err(err) => Err(err.to_string()),
                                                                                            }
                                                                                        }
                                                                                        Err(_) => Err("key_ring lock poisoned".to_owned()),
                                                                                    }
                                                                                }
                                                                                Err(err) => Err(err.to_string()),
                                                                            }
                                                                        }
                                                                        Err(err) => {
                                                                            Err(err.to_string())
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        Err(err) => Err(err.to_string()),
                                                    }
                                                }
                                                #[cfg(not(feature = "pq-mldsa"))]
                                                CID_ANNOUNCE_KIND_GOSSIP_REKEY => Err(
                                                    "gossip ML-KEM-768 rekey requires pq-mldsa feature"
                                                        .to_owned(),
                                                ),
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

                        // Flush committed journal entries (including ratchet step consumption) to
                        // durable storage off the async runtime via group-commit BEFORE notifying
                        // watchers so crash/reboot sees them atomically.
                        if !journal_entries.is_empty()
                            && let Some(ref flusher) = journal_flusher
                            && let Err(err) = flusher.flush_entries(journal_entries).await
                        {
                            warn!(error = %err, "failed to flush durable journal entries");
                        }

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
                                        #[cfg(feature = "pq-mldsa")]
                                        AppliedKind::CidAnnounceGossipRekey => {
                                            m.applied_cid_announces =
                                                m.applied_cid_announces.saturating_add(1);
                                            m.applied_gossip_rekeys =
                                                m.applied_gossip_rekeys.saturating_add(1);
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
            #[cfg(feature = "pq-mldsa")]
            kem_keypair,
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

    /// Install or rotate this node's local FIPS 203 `ML-KEM-768` keypair for incoming
    /// `CID_ANNOUNCE_KIND_GOSSIP_REKEY` post-compromise security re-key bundles.
    #[cfg(feature = "pq-mldsa")]
    pub fn set_gossip_kem_keypair(&self, keypair: GossipKemKeypair) {
        if let Ok(mut guard) = self.kem_keypair.write() {
            *guard = Some(keypair);
        }
    }

    /// Return a cloned snapshot of this handle's bounded `GossipKeyRing`.
    #[must_use]
    pub fn key_ring_snapshot(&self) -> GossipKeyRing {
        self.key_ring.read().expect("key_ring lock").clone()
    }

    /// Seal `delta` into an exact 256-byte `BlindedGossipEnvelope`.
    ///
    /// In `GossipKeyMode::StaticCompat`, seals under `(active_epoch, static_key)`.
    /// In `GossipKeyMode::RatchetStrict` (zero static key in RAM), automatically delegates to
    /// [`Self::seal_ratcheted_delta`] so all gossip broadcasts remain forward-secret.
    pub fn seal_delta(&self, delta: &GossipDelta) -> Result<BlindedGossipEnvelope, GossipError> {
        let maybe_static = {
            let kr = self.key_ring.read().expect("key_ring lock");
            kr.static_key()
                .map(|sk| (kr.active_epoch(), Zeroizing::new(*sk)))
        };
        if let Some((active_epoch, active_key)) = maybe_static {
            let nonce = self.next_nonce();
            BlindedGossipEnvelope::seal(&active_key, active_epoch, nonce, delta)
        } else {
            self.seal_ratcheted_delta(delta)
        }
    }

    /// Seal `delta` into an exact 256-byte forward-secret Option A ratcheted envelope
    /// (per-sender Option A v2 Sender Key when enrolled peers are configured, else legacy v1),
    /// immediately advancing `GossipKeyRing`'s send ratchet chain and zeroizing previous step keys.
    pub fn seal_ratcheted_delta(
        &self,
        delta: &GossipDelta,
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let nonce = self.next_nonce();
        let mut kr = self.key_ring.write().expect("key_ring lock");
        if kr.sender_keys_enabled() {
            let mut salt_16 = [0u8; BLINDED_GOSSIP_SENDER_SALT_BYTES];
            salt_16.copy_from_slice(&nonce[8..]);
            kr.seal_sender_ratcheted_envelope(delta, salt_16)
        } else {
            let mut salt = [0u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES];
            salt.copy_from_slice(&nonce[4..]);
            kr.seal_ratcheted_envelope(delta, salt)
        }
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

    /// Seal and broadcast `delta` inside an exact 256-byte Option A forward-secret ratcheted envelope.
    pub async fn broadcast_ratcheted_delta(
        &self,
        delta: &GossipDelta,
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        let env = self.seal_ratcheted_delta(delta)?;
        self.broadcast_raw_envelope(Bytes::copy_from_slice(&env.to_bytes()))
            .await?;
        Ok(env)
    }

    /// Seal and broadcast a signed `sim_core::SignedRevocation` inside an exact 256-byte Option A
    /// forward-secret ratcheted envelope.
    pub async fn broadcast_ratcheted_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<BlindedGossipEnvelope, GossipError> {
        self.broadcast_ratcheted_delta(&GossipDelta::RevocationNotice(revocation))
            .await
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
        let static_e0 = *derive_static_subroot(&key_e0);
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
            &static_e0,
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
            &static_e0,
            0,
            [2u8; BLINDED_GOSSIP_NONCE_BYTES],
            &GossipDelta::RootFaultEvidenceNotice(post_rot_fault),
        )
        .expect("seal e0 claiming e1")
        .to_bytes();

        let env_e0_cid_announce_e1 = BlindedGossipEnvelope::seal(
            &static_e0,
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
        // across RootManifest, RootFault, RecoveryVeto, and GossipRekey, while still allowing non-root Revocation.
        for (idx, kind) in [
            CID_ANNOUNCE_KIND_ROOT_MANIFEST,
            CID_ANNOUNCE_KIND_ROOT_FAULT,
            CID_ANNOUNCE_KIND_RECOVERY_VETO,
            CID_ANNOUNCE_KIND_GOSSIP_REKEY,
        ]
        .into_iter()
        .enumerate()
        {
            let mut nonce = [4u8; BLINDED_GOSSIP_NONCE_BYTES];
            nonce[0] = 4 + idx as u8;
            let env_e0_root_none = BlindedGossipEnvelope::seal(
                &static_e0,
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
            &static_e0,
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
        let shared_static = *derive_static_subroot(&shared_key);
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
            &shared_static,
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

    #[test]
    fn ratcheted_gossip_enforces_forward_secrecy_out_of_order_replay_and_window() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<OverlapKeyEntry>();
        assert_zeroize_on_drop::<RecvRatchetState>();
        assert_zeroize_on_drop::<GossipKeyRing>();

        let initial_key = blake3::derive_key("test/ratchet-key", b"mesh-ratchet-v008");
        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 21));

        let mut sender = GossipKeyRing::new(5, initial_key);
        let mut receiver = GossipKeyRing::new(5, initial_key);
        assert_ne!(sender.static_key(), Some(&initial_key));
        assert_ne!(sender.send_chain_key(), &initial_key);
        assert_ne!(sender.static_key(), Some(sender.send_chain_key()));

        let make_rev = |target_did: u64, ts: u64| {
            GossipDelta::RevocationNotice(
                SignedRevocation::sign(
                    &kp_root,
                    RevocationBody {
                        target_cid: None,
                        target_did: Some(target_did),
                        issuer: 1,
                        timestamp: ts,
                    },
                )
                .expect("sign rev"),
            )
        };

        let d0 = make_rev(100, 1_700_000_010);
        let d1 = make_rev(101, 1_700_000_011);
        let d2 = make_rev(102, 1_700_000_012);

        let e0 = sender
            .seal_ratcheted_envelope(&d0, [0x10; BLINDED_GOSSIP_RATCHET_SALT_BYTES])
            .expect("seal step 0");
        let e1 = sender
            .seal_ratcheted_envelope(&d1, [0x11; BLINDED_GOSSIP_RATCHET_SALT_BYTES])
            .expect("seal step 1");
        let e2 = sender
            .seal_ratcheted_envelope(&d2, [0x12; BLINDED_GOSSIP_RATCHET_SALT_BYTES])
            .expect("seal step 2");

        let w0 = e0.to_bytes();
        let w1 = e1.to_bytes();
        let w2 = e2.to_bytes();
        assert_eq!(w0.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(w1.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(w2.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(extract_ratchet_step_from_nonce(&e0.nonce), 0);
        assert_eq!(extract_ratchet_step_from_nonce(&e1.nonce), 1);
        assert_eq!(extract_ratchet_step_from_nonce(&e2.nonce), 2);
        assert_eq!(sender.send_step(), 3);

        // Forward secrecy: stealing sender's post-step-2 chain key CANNOT open steps 0, 1, or 2.
        let mut stolen_ring = GossipKeyRing::new(5, *sender.send_chain_key());
        for wire in [&w0, &w1, &w2] {
            assert!(matches!(
                stolen_ring.open_ratcheted_envelope(wire),
                Err(GossipError::AuthenticationFailed)
            ));
        }

        // Forged packet claiming step 20 MUST fail MAC with zero mutation to receiver ratchet state.
        let mut forged = w2;
        forged[1..5].copy_from_slice(&20u32.to_be_bytes());
        assert!(matches!(
            receiver.open_ratcheted_envelope(&forged),
            Err(GossipError::AuthenticationFailed)
        ));
        assert_eq!(receiver.recv_floor(), 0);
        assert_eq!(receiver.skipped_keys_len(), 0);

        // Out-of-order open: open step 2 first -> caches steps 0 and 1, recv_floor remains 0.
        let (opened2, ep2, step2) = receiver.open_ratcheted_envelope(&w2).expect("open step 2");
        assert_eq!(opened2, d2);
        assert_eq!(ep2, 5);
        assert_eq!(step2, 2);
        assert_eq!(receiver.recv_floor(), 0);
        assert_eq!(receiver.skipped_keys_len(), 2);

        // Replay of step 2 is rejected immediately.
        assert!(matches!(
            receiver.open_ratcheted_envelope(&w2),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 2, .. })
        ));

        // Open step 0 -> consumes & zeroizes skipped key 0, advances recv_floor to 1.
        let (opened0, ep0, step0) = receiver.open_ratcheted_envelope(&w0).expect("open step 0");
        assert_eq!(opened0, d0);
        assert_eq!(ep0, 5);
        assert_eq!(step0, 0);
        assert_eq!(receiver.recv_floor(), 1);
        assert_eq!(receiver.skipped_keys_len(), 1);

        // Open step 1 -> consumes & zeroizes skipped key 1, advances recv_floor past consumed 2 -> 3!
        let (opened1, ep1, step1) = receiver.open_ratcheted_envelope(&w1).expect("open step 1");
        assert_eq!(opened1, d1);
        assert_eq!(ep1, 5);
        assert_eq!(step1, 1);
        assert_eq!(receiver.recv_floor(), 3);
        assert_eq!(receiver.skipped_keys_len(), 0);

        // Replay of step 0 (< recv_floor) and step > recv_floor + MAX_RATCHET_SKIP rejected.
        assert!(matches!(
            receiver.open_ratcheted_envelope(&w0),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 0, .. })
        ));
        let mut far_future = w2;
        far_future[1..5].copy_from_slice(&(3 + MAX_RATCHET_SKIP + 1).to_be_bytes());
        assert!(matches!(
            receiver.open_ratcheted_envelope(&far_future),
            Err(GossipError::RatchetReplayOrOutOfWindow { .. })
        ));
    }

    #[test]
    fn ratchet_strict_and_five_sender_keys_eliminate_k0_and_step0_collisions() {
        let epoch_root = blake3::derive_key("test/sender-keys", b"mesh-v009-5node");
        let static_sub = *derive_static_subroot(&epoch_root);
        let peers: BTreeSet<Did> = [1, 2, 3, 4, 5].into_iter().collect();
        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 31));

        let mut rings: BTreeMap<Did, GossipKeyRing> = peers
            .iter()
            .map(|&did| {
                let ring = GossipKeyRing::new_for_mesh(
                    7,
                    epoch_root,
                    did,
                    peers.clone(),
                    GossipKeyMode::RatchetStrict,
                );
                assert_eq!(ring.mode(), GossipKeyMode::RatchetStrict);
                assert!(!ring.has_static_key());
                assert!(ring.static_key().is_none());
                assert!(ring.recv_chain_state(did).is_none());
                (did, ring)
            })
            .collect();

        // Static envelope sealed under the derived static sub-root MUST fail in RatchetStrict!
        let static_delta = GossipDelta::RevocationNotice(
            SignedRevocation::sign(
                &kp_root,
                RevocationBody {
                    target_cid: None,
                    target_did: Some(500),
                    issuer: 1,
                    timestamp: 10,
                },
            )
            .expect("sign rev"),
        );
        let static_env = BlindedGossipEnvelope::seal(&static_sub, 7, [0xAA; 24], &static_delta)
            .expect("seal static")
            .to_bytes();
        assert!(matches!(
            rings[&1].open_envelope(&static_env, 0),
            Err(GossipError::AuthenticationFailed)
        ));

        // Durable export before any step MUST NOT persist unratcheted k_0!
        let pre_step_durable = rings[&1].to_durable_state();
        assert!(pre_step_durable.send_chain_key.is_none());
        assert!(pre_step_durable.recv_chains.is_empty());

        // All 5 nodes concurrently emit steps 0, 1, 2 with zero step-0 collisions!
        let mut envelopes: Vec<(Did, u32, [u8; BLINDED_GOSSIP_WIRE_BYTES], GossipDelta)> =
            Vec::new();
        for &sender_did in &peers {
            let ring = rings.get_mut(&sender_did).expect("sender ring");
            for step in 0..3u32 {
                let delta = GossipDelta::RevocationNotice(
                    SignedRevocation::sign(
                        &kp_root,
                        RevocationBody {
                            target_cid: None,
                            target_did: Some(sender_did * 100 + u64::from(step)),
                            issuer: 1,
                            timestamp: 100 + sender_did * 10 + u64::from(step),
                        },
                    )
                    .expect("sign delta"),
                );
                let mut salt_16 = [0u8; BLINDED_GOSSIP_SENDER_SALT_BYTES];
                salt_16[0] = sender_did as u8;
                salt_16[1] = step as u8;
                let env = ring
                    .seal_sender_ratcheted_envelope(&delta, salt_16)
                    .expect("seal sender ratcheted");
                let wire = env.to_bytes();
                assert_eq!(wire.len(), 256);
                envelopes.push((sender_did, step, wire, delta));
            }
        }

        // Deliver all envelopes from other 4 peers to each node and verify exact sender attribution + zero k_0 retention.
        for &recv_did in &peers {
            let ring = rings.get_mut(&recv_did).expect("recv ring");
            for (sender_did, expected_step, wire, expected_delta) in &envelopes {
                if *sender_did == recv_did {
                    continue;
                }
                let (opened, ep, got_sender, got_step) = ring
                    .open_sender_ratcheted_envelope(wire)
                    .expect("open peer sender-key envelope");
                assert_eq!(ep, 7);
                assert_eq!(got_sender, *sender_did);
                assert_eq!(got_step, *expected_step);
                assert_eq!(&opened, expected_delta);

                // Replay rejected per-sender!
                assert!(matches!(
                    ring.open_sender_ratcheted_envelope(wire),
                    Err(GossipError::RatchetReplayOrOutOfWindow {
                        step,
                        ..
                    }) if step == *expected_step
                ));
            }

            // Verify zero k_{0, did} retained in RAM for self or any peer.
            let k0_self = derive_sender_ratchet_root(&epoch_root, recv_did);
            assert_ne!(ring.send_chain_key(), &*k0_self);
            for &peer_did in &peers {
                if peer_did == recv_did {
                    continue;
                }
                let k0_peer = derive_sender_ratchet_root(&epoch_root, peer_did);
                let st = ring.recv_chain_state(peer_did).expect("peer state");
                assert_eq!(st.floor(), 3);
                assert_eq!(st.skipped_keys_len(), 0);
                assert_ne!(st.chain_key(), &*k0_peer);
            }
        }
    }

    #[cfg(feature = "pq-mldsa")]
    #[test]
    fn mlkem768_rekey_bundle_verifies_decapsulates_and_heals_key_ring() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<GossipKemKeypair>();

        let root_pq = AgileKeypair::from_u64_seed(1, sim_core::SigAlg::HybridEd25519MlDsa44, 9001)
            .expect("hybrid root keypair");
        let mut reg = KeyRegistry::new();
        reg.register_agile_keypair(&root_pq);

        let kem_peer_a = GossipKemKeypair::from_u64_seed(10, 1001);
        let kem_peer_b = GossipKemKeypair::from_u64_seed(20, 2002);
        let kem_outsider = GossipKemKeypair::from_u64_seed(30, 3003);
        assert_eq!(
            kem_peer_a.encapsulation_key_bytes().len(),
            MLKEM768_ENCAP_KEY_BYTES
        );

        let (bundle, issuer_secret) = GossipRekeyBundle::seal_and_sign(
            &root_pq,
            1,
            2,
            &[
                (10, kem_peer_a.encapsulation_key_bytes()),
                (20, kem_peer_b.encapsulation_key_bytes()),
            ],
            [0x77u8; 32],
        )
        .expect("seal & sign rekey bundle");
        assert_eq!(bundle.recipients.len(), 2);
        assert_eq!(
            bundle.recipients[0].kem_ciphertext.len(),
            MLKEM768_CIPHERTEXT_BYTES
        );
        assert_eq!(
            bundle.recipients[1].kem_ciphertext.len(),
            MLKEM768_CIPHERTEXT_BYTES
        );

        // CBOR roundtrip & agile signature verification.
        let raw_cbor = to_dag_cbor(&bundle).expect("cbor encode");
        let decoded: GossipRekeyBundle = from_dag_cbor(&raw_cbor).expect("cbor decode");
        decoded.verify_with_registry(&reg).expect("verify bundle");

        let sec_a = decoded
            .decapsulate_for(&kem_peer_a)
            .expect("decapsulate peer A");
        let sec_b = decoded
            .decapsulate_for(&kem_peer_b)
            .expect("decapsulate peer B");
        assert_eq!(*sec_a, *issuer_secret);
        assert_eq!(*sec_b, *issuer_secret);
        assert!(decoded.decapsulate_for(&kem_outsider).is_err());

        // Tampered wrap_tag fails closed.
        let mut bad_bundle = decoded.clone();
        bad_bundle.recipients[0].wrap_tag[0] ^= 0xFF;
        assert!(bad_bundle.verify_with_registry(&reg).is_err());
        assert!(matches!(
            bad_bundle.decapsulate_for(&kem_peer_a),
            Err(GossipError::AuthenticationFailed)
        ));

        // Applying ML-KEM rekey heals both rings to identical post-rekey state and enforces monotonic rekey_gen.
        let compromised_key = blake3::derive_key("test/compromised", b"pre-rekey");
        let compromised_static = *derive_static_subroot(&compromised_key);
        let mut ring_a = GossipKeyRing::new(2, compromised_key);
        let mut ring_b = GossipKeyRing::new(2, compromised_key);
        ring_a
            .apply_mlkem_rekey(1, *sec_a)
            .expect("apply rekey gen 1 on A");
        ring_b
            .apply_mlkem_rekey(1, *sec_b)
            .expect("apply rekey gen 1 on B");
        assert_eq!(ring_a.rekey_gen(), 1);
        assert_eq!(ring_a.static_key(), ring_b.static_key());
        assert_ne!(ring_a.static_key(), Some(&compromised_static));
        assert_ne!(ring_a.static_key(), Some(&compromised_key));

        // Replay of same or older rekey_gen fails closed.
        assert!(matches!(
            ring_a.apply_mlkem_rekey(1, [0xAA; 32]),
            Err(GossipError::NonMonotonicRekeyGen {
                candidate_gen: 1,
                current_gen: 1
            })
        ));
    }

    #[test]
    fn prepared_sender_ratchet_open_and_commit_enforces_single_pass_replay_and_race_checks() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<PreparedSenderRatchetOpen>();

        let epoch_root = blake3::derive_key("test/prepared-ratchet", b"mesh-wave1c");
        let next_epoch_root = blake3::derive_key("test/prepared-ratchet", b"mesh-wave1c-next");
        let peers: BTreeSet<Did> = [1, 2, 3].into_iter().collect();
        let kp_root = DaemonKeypair::from_seed(1, test_seed(1, 55));

        let mut sender = GossipKeyRing::new_for_mesh(
            9,
            epoch_root,
            2,
            peers.clone(),
            GossipKeyMode::RatchetStrict,
        );
        let mut receiver =
            GossipKeyRing::new_for_mesh(9, epoch_root, 1, peers, GossipKeyMode::RatchetStrict);

        let make_delta = |did: u64, ts: u64| {
            GossipDelta::RevocationNotice(
                SignedRevocation::sign(
                    &kp_root,
                    RevocationBody {
                        target_cid: None,
                        target_did: Some(did),
                        issuer: 1,
                        timestamp: ts,
                    },
                )
                .expect("sign rev"),
            )
        };

        let d0 = make_delta(700, 1_000);
        let d1 = make_delta(701, 1_001);
        let d2 = make_delta(702, 1_002);
        let d3 = make_delta(703, 1_003);

        let w0 = sender
            .seal_sender_ratcheted_envelope(&d0, [0x20; BLINDED_GOSSIP_SENDER_SALT_BYTES])
            .expect("seal step 0")
            .to_bytes();
        let w1 = sender
            .seal_sender_ratcheted_envelope(&d1, [0x21; BLINDED_GOSSIP_SENDER_SALT_BYTES])
            .expect("seal step 1")
            .to_bytes();
        let w2 = sender
            .seal_sender_ratcheted_envelope(&d2, [0x22; BLINDED_GOSSIP_SENDER_SALT_BYTES])
            .expect("seal step 2")
            .to_bytes();
        let w3 = sender
            .seal_sender_ratcheted_envelope(&d3, [0x23; BLINDED_GOSSIP_SENDER_SALT_BYTES])
            .expect("seal step 3")
            .to_bytes();

        // Forged envelope fails immutable prepare without mutating receiver state.
        let mut forged = w0;
        forged[255] ^= 0xFF;
        assert!(matches!(
            receiver.prepare_sender_ratchet_open(&forged),
            Err(GossipError::AuthenticationFailed)
        ));
        assert_eq!(receiver.recv_floor_for(2), Some(0));

        // Simulate concurrent prepare of step 0 and step 2 on immutable &receiver.
        let prep0_stale = receiver
            .prepare_sender_ratchet_open(&w0)
            .expect("prepare step 0");
        let prep2 = receiver
            .prepare_sender_ratchet_open(&w2)
            .expect("prepare step 2");
        assert_eq!(prep2.active_epoch, 9);
        assert_eq!(prep2.sender_did, 2);
        assert_eq!(prep2.step, 2);
        assert_eq!(prep2.delta, d2);

        // Commit step 2 first -> advances chain_step to 3 and caches skipped keys 0 & 1.
        let (opened2, ep2, sender2, step2) = receiver
            .commit_prepared_sender_ratchet(prep2)
            .expect("commit step 2");
        assert_eq!((opened2, ep2, sender2, step2), (d2, 9, 2, 2));
        assert_eq!(receiver.recv_floor_for(2), Some(0));
        assert_eq!(receiver.skipped_keys_len_for(2), 2);

        // Committing the stale step-0 preparation whose expected_chain_step was 0 MUST fail
        // with AuthenticationFailed so the worker safely retries instead of regressing chain_step!
        assert!(matches!(
            receiver.commit_prepared_sender_ratchet(prep0_stale),
            Err(GossipError::AuthenticationFailed)
        ));
        assert_eq!(
            receiver.recv_chain_state(2).expect("peer 2").chain_step(),
            3
        );

        // Re-preparing step 0 & step 1 from skipped_keys commits cleanly out of order!
        let prep0 = receiver
            .prepare_sender_ratchet_open(&w0)
            .expect("prepare skipped step 0");
        let prep1 = receiver
            .prepare_sender_ratchet_open(&w1)
            .expect("prepare skipped step 1");
        let (opened1, _, _, step1) = receiver
            .commit_prepared_sender_ratchet(prep1)
            .expect("commit skipped step 1");
        assert_eq!((opened1, step1), (d1, 1));
        let (opened0, _, _, step0) = receiver
            .commit_prepared_sender_ratchet(prep0)
            .expect("commit skipped step 0");
        assert_eq!((opened0, step0), (d0, 0));
        assert_eq!(receiver.recv_floor_for(2), Some(3));
        assert_eq!(receiver.skipped_keys_len_for(2), 0);

        // Replay of step 2 fails closed at prepare time.
        assert!(matches!(
            receiver.prepare_sender_ratchet_open(&w2),
            Err(GossipError::RatchetReplayOrOutOfWindow { step: 2, .. })
        ));

        // Concurrent rekey_gen bump invalidates a prepared open cleanly.
        let mut receiver_rekey = receiver.clone();
        let prep3_for_rekey = receiver_rekey
            .prepare_sender_ratchet_open(&w3)
            .expect("prepare step 3 before rekey");
        receiver_rekey
            .apply_mlkem_rekey(1, [0x99u8; 32])
            .expect("apply mlkem rekey");
        assert!(matches!(
            receiver_rekey.commit_prepared_sender_ratchet(prep3_for_rekey),
            Err(GossipError::AuthenticationFailed)
        ));

        // Concurrent epoch rotation invalidates a prepared open cleanly.
        let prep3_for_rotate = receiver
            .prepare_sender_ratchet_open(&w3)
            .expect("prepare step 3 before rotate");
        receiver.rotate_epoch(10, next_epoch_root, 1, None);
        assert!(matches!(
            receiver.commit_prepared_sender_ratchet(prep3_for_rotate),
            Err(GossipError::AuthenticationFailed)
        ));
    }
}
