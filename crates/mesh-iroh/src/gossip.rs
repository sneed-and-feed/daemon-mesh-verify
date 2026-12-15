//! Signed CRDT anti-entropy gossip over `iroh-gossip` (`Gossip::builder().spawn(...)`).
//!
//! Propagates Ed25519-signed `RevocationNotice` (`sim_core::SignedRevocation`) and
//! `FaultEvidenceNotice` (`SignedFaultEvidence` wrapping `sim_core::FaultEvidence`)
//! across mesh peers on a deterministic root-derived `TopicId`. Signatures are verified
//! BEFORE acquiring any mutable `NodeState` lock, then merged via unmodified `sim-core`
//! CRDT join-semilattice functions (`merge_revocations` / `merge_equivocators`).

use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::EndpointId;
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::{Gossip, TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, FaultEvidence, KeyRegistry, NodeState, SignedRevocation,
    Timestamp, WireError, blake3_cid, from_dag_cbor, merge_equivocators, merge_revocations,
    to_dag_cbor, verify_ed25519,
};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::cache::CidCache;
use crate::rotation::{KeyRotationLedger, KeyRotationRecord, RotationOutcome, apply_key_rotation};
use crate::wire::MAX_FRAME_BYTES;

/// Domain prefix for deterministic per-mesh revocation/equivocation gossip `TopicId` derivation.
pub const REVOCATION_TOPIC_DOMAIN: &[u8] = b"daemon-mesh-revocations/v1";

/// Domain prefix for Ed25519-signed gossip `FaultEvidence` notices.
pub const DOMAIN_GOSSIP_FAULT: &[u8] = b"daemon-mesh/v1/gossip-fault";

/// Derive the deterministic 32-byte `TopicId` for a mesh rooted at `root_did_bytes`:
/// `blake3::hash(b"daemon-mesh-revocations/v1" || root_did_bytes)`.
#[must_use]
pub fn revocation_topic_id(root_did_bytes: &[u8]) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REVOCATION_TOPIC_DOMAIN);
    hasher.update(root_did_bytes);
    TopicId::from_bytes(*hasher.finalize().as_bytes())
}

/// Errors emitted by `mesh-iroh` gossip subscription or broadcast operations.
#[derive(Debug, Error)]
pub enum GossipError {
    #[error("iroh-gossip API error: {0}")]
    Api(String),
    #[error("gossip DAG-CBOR codec error: {0}")]
    Wire(#[from] WireError),
    #[error("gossip payload size {size} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")]
    PayloadTooLarge { size: usize },
    #[error("gossip cryptographic verification failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("fault evidence is invalid (identical root hashes {0})")]
    TrivialFaultEvidence(u64),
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

/// Signed CBOR CRDT delta broadcast over `iroh-gossip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "delta", rename_all = "camelCase")]
pub enum GossipDelta {
    /// Monotonic CID/DID revocation notice (`sim_core::SignedRevocation`).
    RevocationNotice(SignedRevocation),
    /// Monotonic equivocation quarantine notice (`sim_core::FaultEvidence`).
    FaultEvidenceNotice(SignedFaultEvidence),
    /// Authenticated offline Ed25519 key rotation record (`KeyRotationRecord`).
    KeyRotation(KeyRotationRecord),
}

impl GossipDelta {
    /// Encode to canonical DAG-CBOR, enforcing `MAX_FRAME_BYTES`.
    pub fn encode_cbor(&self) -> Result<Bytes, GossipError> {
        let raw = to_dag_cbor(self)?;
        if raw.len() > MAX_FRAME_BYTES {
            return Err(GossipError::PayloadTooLarge { size: raw.len() });
        }
        Ok(Bytes::from(raw))
    }

    /// Decode from canonical DAG-CBOR, enforcing `MAX_FRAME_BYTES` BEFORE decode.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, GossipError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(GossipError::PayloadTooLarge { size: bytes.len() });
        }
        Ok(from_dag_cbor(bytes)?)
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
    pub rejected_invalid_messages: u64,
    pub neighbor_up_events: u64,
    pub last_applied_unix_ms: Option<u64>,
}

/// Active gossip topic handle bound to a node's shared `NodeState` and `KeyRegistry`.
#[derive(Debug)]
pub struct GossipHandle {
    gossip: Gossip,
    topic_id: TopicId,
    sender: GossipSender,
    metrics: Arc<RwLock<GossipMetrics>>,
    state_version_rx: watch::Receiver<u64>,
    worker: JoinHandle<()>,
}

impl GossipHandle {
    /// Subscribe to `topic_id` with `bootstrap` peers and spawn the signature-verifying
    /// CRDT merge and key-rotation background task.
    pub async fn subscribe_and_spawn(
        gossip: Gossip,
        topic_id: TopicId,
        bootstrap: Vec<EndpointId>,
        state: Arc<RwLock<NodeState>>,
        registry: Arc<RwLock<KeyRegistry>>,
        rotation_ledger: Arc<RwLock<KeyRotationLedger>>,
        cache: Arc<RwLock<CidCache>>,
    ) -> Result<Self, GossipError> {
        let topic = gossip
            .subscribe(topic_id, bootstrap)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))?;
        let (sender, mut receiver) = topic.split();
        let metrics = Arc::new(RwLock::new(GossipMetrics::default()));
        let (version_tx, version_rx) = watch::channel(0u64);

        let metrics_bg = Arc::clone(&metrics);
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

                        // Step 1: Bounded CBOR decode (enforces MAX_FRAME_BYTES before decode).
                        let delta = match GossipDelta::decode_cbor(&msg.content) {
                            Ok(d) => d,
                            Err(err) => {
                                warn!(error = %err, "rejected malformed gossip delta");
                                if let Ok(mut m) = metrics_bg.write() {
                                    m.rejected_invalid_messages =
                                        m.rejected_invalid_messages.saturating_add(1);
                                }
                                continue;
                            }
                        };

                        // Step 2 & 3: Verify Ed25519 signature and apply CRDT / rotation update.
                        enum AppliedKind {
                            Revocation,
                            Fault,
                            Rotation,
                            RotationEquivocation,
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
            metrics,
            state_version_rx: version_rx,
            worker,
        })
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

    /// Return a watch receiver incremented on every neighbor-up or applied CRDT delta.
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

    /// Broadcast a signed `sim_core::SignedRevocation` across the gossip swarm.
    pub async fn broadcast_revocation(
        &self,
        revocation: SignedRevocation,
    ) -> Result<(), GossipError> {
        let payload = GossipDelta::RevocationNotice(revocation).encode_cbor()?;
        self.sender
            .broadcast(payload)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))
    }

    /// Broadcast a signed `SignedFaultEvidence` across the gossip swarm.
    pub async fn broadcast_fault_evidence(
        &self,
        evidence: SignedFaultEvidence,
    ) -> Result<(), GossipError> {
        let payload = GossipDelta::FaultEvidenceNotice(evidence).encode_cbor()?;
        self.sender
            .broadcast(payload)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))
    }

    /// Broadcast an authenticated `KeyRotationRecord` across the gossip swarm.
    pub async fn broadcast_key_rotation(
        &self,
        record: KeyRotationRecord,
    ) -> Result<(), GossipError> {
        let payload = GossipDelta::KeyRotation(record).encode_cbor()?;
        self.sender
            .broadcast(payload)
            .await
            .map_err(|e| GossipError::Api(format!("{e:#}")))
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
