//! Live multi-node QUIC proximity witness protocol (`DAEMON_WITNESS_ALPN`),
//! `RangingSensor` HAL seam, `WitnessProvider`, and injectable `Clock` boundary.
//!
//! Isolates ONLY the thin physical distance-measurement sensor behind `RangingSensor`,
//! while witness challenge/receipt exchange, channel binding, and Ed25519 signing execute
//! over live peer-to-peer QUIC streams using each witness node's own private key.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use iroh::endpoint::{Connection, ConnectionError};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use sim_core::{
    Cid, CryptoError, DaemonKeypair, Did, DistanceCm, Hash, KeyRegistry, SignedWitnessReceipt,
    Timestamp, WireError, WitnessReceiptBody, from_dag_cbor, to_dag_cbor,
};
use thiserror::Error;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::handler::{
    CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON, SharedDaemonContext,
};
use crate::wire::{MAX_FRAME_BYTES, WireFrameError, read_raw_tagged_frame, write_raw_tagged_frame};

/// ALPN identifier for live peer-to-peer proximity witness attestation over Iroh QUIC.
pub const DAEMON_WITNESS_ALPN: &[u8] = b"/sneed-daemon/witness-cbor/1";

/// Leading wire tag for `WitnessChallenge` frames on `DAEMON_WITNESS_ALPN`.
pub const TAG_WITNESS_CHALLENGE: u8 = 0x10;

/// Leading wire tag for `WitnessResponse` frames on `DAEMON_WITNESS_ALPN`.
pub const TAG_WITNESS_RESPONSE: u8 = 0x11;

mod serde_bytes_16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 16], D::Error> {
        let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(buf.len(), &"exactly 16 nonce bytes"))
    }
}

/// Injectable timestamp source for deterministic evaluation and live operation.
pub trait Clock: Send + Sync + fmt::Debug + 'static {
    /// Return the current timestamp in Unix seconds.
    fn now_unix_secs(&self) -> Timestamp;
}

/// Production wall-clock implementation backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> Timestamp {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Deterministic virtual clock for reproducible loopback and integration tests.
#[derive(Debug)]
pub struct VirtualClock {
    now: AtomicU64,
}

impl VirtualClock {
    #[must_use]
    pub const fn new(initial_unix_secs: Timestamp) -> Self {
        Self {
            now: AtomicU64::new(initial_unix_secs),
        }
    }

    pub fn set(&self, unix_secs: Timestamp) {
        self.now.store(unix_secs, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_secs: Timestamp) -> Timestamp {
        self.now
            .fetch_add(delta_secs, Ordering::SeqCst)
            .saturating_add(delta_secs)
    }
}

impl Clock for VirtualClock {
    fn now_unix_secs(&self) -> Timestamp {
        self.now.load(Ordering::SeqCst)
    }
}

/// Errors produced by proximity witness ranging sensors, wire framing, or live QUIC collection.
#[derive(Debug, Error)]
pub enum WitnessError {
    #[error("cryptographic signing error while creating witness receipt: {0}")]
    Crypto(#[from] CryptoError),
    #[error("DAG-CBOR codec error in witness protocol: {0}")]
    Cbor(#[from] WireError),
    #[error("witness wire framing error: {0}")]
    Wire(#[from] WireFrameError),
    #[error("witness provider unavailable: {0}")]
    Unavailable(String),
    #[error("witness QUIC transport error: {0}")]
    Transport(String),
    #[error("witness rejected challenge (code {code}): {reason}")]
    Rejected { code: u32, reason: String },
    #[error("witness response integrity error: {0}")]
    InvalidResponse(String),
    #[error(
        "insufficient live witness quorum: collected {collected}, required {required} ({detail})"
    )]
    InsufficientQuorum {
        collected: usize,
        required: usize,
        detail: String,
    },
}

/// Thin physical distance-measurement HAL seam (the ONLY hardware-abstracted boundary
/// in the witness stack — zero RF drivers included).
pub trait RangingSensor: Send + Sync {
    /// Measure physical peer distance in centimeters for an authenticated QUIC `EndpointId`.
    fn measure_distance_cm(&self, peer: EndpointId) -> Result<u32, WitnessError>;
}

/// Deterministic loopback / static `RangingSensor` backed strictly by `BTreeMap`.
#[derive(Debug, Clone)]
pub struct StaticRangingSensor {
    default_distance_cm: Option<u32>,
    per_peer_cm: BTreeMap<EndpointId, u32>,
}

impl StaticRangingSensor {
    /// Construct a deterministic sensor returning `default_distance_cm` for any peer.
    #[must_use]
    pub const fn new(default_distance_cm: u32) -> Self {
        Self {
            default_distance_cm: Some(default_distance_cm),
            per_peer_cm: BTreeMap::new(),
        }
    }

    /// Construct a fail-closed sensor that reports `Unavailable` unless explicitly configured.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            default_distance_cm: None,
            per_peer_cm: BTreeMap::new(),
        }
    }

    /// Override the measured distance in centimeters for a specific `EndpointId`.
    pub fn set_peer_distance(&mut self, peer: EndpointId, distance_cm: u32) {
        self.per_peer_cm.insert(peer, distance_cm);
    }
}

impl RangingSensor for StaticRangingSensor {
    fn measure_distance_cm(&self, peer: EndpointId) -> Result<u32, WitnessError> {
        if let Some(&d) = self.per_peer_cm.get(&peer) {
            return Ok(d);
        }
        self.default_distance_cm.ok_or_else(|| {
            WitnessError::Unavailable("ranging sensor not configured on node".to_owned())
        })
    }
}

/// Challenge sent by a presenter to a witness `DaemonNode` over `DAEMON_WITNESS_ALPN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessChallenge {
    pub subject: Did,
    #[serde(with = "serde_bytes_16")]
    pub nonce: [u8; 16],
    pub epoch_cid: Cid,
    pub epoch_hash: Hash,
    pub timestamp: Timestamp,
}

impl WitnessChallenge {
    /// Construct a canonical `WitnessChallenge` binding `epoch_hash = epoch_cid.to_hash53()`.
    #[must_use]
    pub const fn new(subject: Did, nonce: [u8; 16], epoch_cid: Cid, timestamp: Timestamp) -> Self {
        Self {
            subject,
            nonce,
            epoch_cid,
            epoch_hash: epoch_cid.to_hash53(),
            timestamp,
        }
    }
}

/// Response returned by a witness `DaemonNode` over `DAEMON_WITNESS_ALPN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum WitnessResponse {
    /// Witness verified channel binding, ranged the peer, and signed a receipt with its own key.
    Receipt {
        #[serde(with = "serde_bytes_16")]
        nonce: [u8; 16],
        receipt: SignedWitnessReceipt,
    },
    /// Witness rejected the challenge fail-closed (e.g., `403 channel-binding-mismatch`).
    Rejected { code: u32, reason: String },
}

/// Live QUIC `ProtocolHandler` registered on every `DaemonNode` for `DAEMON_WITNESS_ALPN`.
#[derive(Clone)]
pub struct WitnessHandler {
    keypair: DaemonKeypair,
    ctx: SharedDaemonContext,
    ranging_sensor: Arc<dyn RangingSensor>,
}

impl fmt::Debug for WitnessHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessHandler")
            .field("did", &self.keypair.did())
            .finish_non_exhaustive()
    }
}

impl WitnessHandler {
    #[must_use]
    pub fn new(
        keypair: DaemonKeypair,
        ctx: SharedDaemonContext,
        ranging_sensor: Arc<dyn RangingSensor>,
    ) -> Self {
        Self {
            keypair,
            ctx,
            ranging_sensor,
        }
    }

    async fn send_response(
        send: &mut iroh::endpoint::SendStream,
        resp: &WitnessResponse,
    ) -> Result<(), WitnessError> {
        let payload = to_dag_cbor(resp)?;
        if payload.len() + crate::wire::FRAME_HEADER_BYTES > MAX_FRAME_BYTES {
            return Err(WitnessError::Wire(WireFrameError::FrameTooLarge {
                size: payload.len() + crate::wire::FRAME_HEADER_BYTES,
            }));
        }
        let _ = write_raw_tagged_frame(send, TAG_WITNESS_RESPONSE, &payload).await?;
        Ok(())
    }
}

impl ProtocolHandler for WitnessHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote_id = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;

        let (tag, payload, _len) = match read_raw_tagged_frame(&mut recv).await {
            Ok(v) => v,
            Err(err) => {
                debug!(error = %err, remote = %remote_id.fmt_short(), "rejected malformed witness frame");
                let _ = Self::send_response(
                    &mut send,
                    &WitnessResponse::Rejected {
                        code: 400,
                        reason: format!("wire-read-error: {err}"),
                    },
                )
                .await;
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return Ok(());
            }
        };

        if tag != TAG_WITNESS_CHALLENGE {
            let _ = Self::send_response(
                &mut send,
                &WitnessResponse::Rejected {
                    code: 400,
                    reason: format!("unexpected-witness-tag-0x{tag:02x}"),
                },
            )
            .await;
            let _ = send.finish();
            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
            return Ok(());
        }

        let challenge: WitnessChallenge = match from_dag_cbor(&payload) {
            Ok(c) => c,
            Err(err) => {
                let _ = Self::send_response(
                    &mut send,
                    &WitnessResponse::Rejected {
                        code: 400,
                        reason: format!("challenge-cbor-decode-error: {err}"),
                    },
                )
                .await;
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return Ok(());
            }
        };

        // 1. Strict cryptographic channel binding against synchronized base_registry.
        let key_matches = self
            .ctx
            .registry
            .read()
            .ok()
            .and_then(|reg| reg.get(challenge.subject).copied())
            .is_some_and(|vk| vk.as_bytes() == remote_id.as_bytes());
        if !key_matches {
            warn!(
                subject = challenge.subject,
                remote = %remote_id.fmt_short(),
                "witness channel-binding-mismatch: caller Ed25519 key does not match registry"
            );
            let _ = Self::send_response(
                &mut send,
                &WitnessResponse::Rejected {
                    code: CHANNEL_BINDING_CLOSE_CODE,
                    reason: "channel-binding-mismatch".to_owned(),
                },
            )
            .await;
            let _ = send.finish();
            let _ = timeout(Duration::from_millis(50), send.stopped()).await;
            conn.close(
                CHANNEL_BINDING_CLOSE_CODE.into(),
                CHANNEL_BINDING_CLOSE_REASON,
            );
            return Ok(());
        }

        // 2. Verify epoch hash binding, non-self witnessing, and non-revoked/non-equivocating status.
        let rejection = if challenge.epoch_hash != challenge.epoch_cid.to_hash53() {
            Some((400, "epoch-hash-mismatch".to_owned()))
        } else if challenge.subject == self.keypair.did() {
            Some((403, "self-witnessing-forbidden".to_owned()))
        } else {
            match self.ctx.state.read() {
                Ok(state) => {
                    if state.revoked_dids.contains(&challenge.subject) {
                        Some((403, "subject-revoked".to_owned()))
                    } else if state.equivocators.contains(&challenge.subject) {
                        Some((403, "subject-equivocating".to_owned()))
                    } else {
                        None
                    }
                }
                Err(_) => Some((500, "state-lock-poisoned".to_owned())),
            }
        };

        if let Some((code, reason)) = rejection {
            let _ =
                Self::send_response(&mut send, &WitnessResponse::Rejected { code, reason }).await;
            let _ = send.finish();
            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
            return Ok(());
        }

        // 3. Measure physical distance via the isolated `RangingSensor` HAL seam.
        let distance_cm = match self.ranging_sensor.measure_distance_cm(remote_id) {
            Ok(d) => d,
            Err(err) => {
                let _ = Self::send_response(
                    &mut send,
                    &WitnessResponse::Rejected {
                        code: 503,
                        reason: format!("ranging-sensor-error: {err}"),
                    },
                )
                .await;
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return Ok(());
            }
        };

        // 4. Sign real `SignedWitnessReceipt` using this witness node's OWN private Ed25519 key.
        let witness_ts = self.ctx.clock.now_unix_secs();
        let response = match SignedWitnessReceipt::sign(
            &self.keypair,
            WitnessReceiptBody {
                witness: self.keypair.did(),
                subject: challenge.subject,
                epoch_cid: challenge.epoch_cid,
                distance_cm: u64::from(distance_cm),
                timestamp: witness_ts,
            },
        ) {
            Ok(receipt) => WitnessResponse::Receipt {
                nonce: challenge.nonce,
                receipt,
            },
            Err(err) => WitnessResponse::Rejected {
                code: 500,
                reason: format!("witness-sign-error: {err}"),
            },
        };

        let _ = Self::send_response(&mut send, &response).await;
        let _ = send.finish();
        let _ = timeout(Duration::from_secs(2), conn.closed()).await;
        Ok(())
    }
}

/// Query a single live witness `DaemonNode` over `DAEMON_WITNESS_ALPN`, returning both the
/// decoded `WitnessResponse` and any QUIC application close error (such as `403` channel binding).
pub async fn request_witness_over_quic(
    endpoint: &Endpoint,
    target: EndpointAddr,
    challenge: WitnessChallenge,
    per_peer_timeout: Duration,
) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
    let payload = to_dag_cbor(&challenge)?;
    timeout(per_peer_timeout, async move {
        let conn = endpoint
            .connect(target, DAEMON_WITNESS_ALPN)
            .await
            .map_err(|e| WitnessError::Transport(format!("connect failed: {e:#}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| WitnessError::Transport(format!("open_bi failed: {e:#}")))?;

        let _ = write_raw_tagged_frame(&mut send, TAG_WITNESS_CHALLENGE, &payload).await?;
        let _ = send.finish();

        let (tag, resp_payload, _len) = read_raw_tagged_frame(&mut recv).await?;
        if tag != TAG_WITNESS_RESPONSE {
            conn.close(0u32.into(), b"unexpected-tag");
            return Err(WitnessError::InvalidResponse(format!(
                "expected witness response tag 0x{TAG_WITNESS_RESPONSE:02x}, got 0x{tag:02x}"
            )));
        }
        let resp: WitnessResponse = from_dag_cbor(&resp_payload)?;

        let close_err = match &resp {
            WitnessResponse::Rejected { code, reason }
                if *code == CHANNEL_BINDING_CLOSE_CODE && reason == "channel-binding-mismatch" =>
            {
                timeout(Duration::from_millis(500), conn.closed())
                    .await
                    .ok()
            }
            _ => {
                conn.close(0u32.into(), b"done");
                None
            }
        };

        Ok((resp, close_err))
    })
    .await
    .map_err(|_| WitnessError::Transport("witness QUIC request timed out".to_owned()))?
}

/// Pluggable proximity witness HAL boundary (e.g., live multi-node `QuicWitnessProvider`
/// over `DAEMON_WITNESS_ALPN`, or deterministic `LoopbackWitnessProvider` mocks in tests).
pub trait WitnessProvider: Send + Sync + fmt::Debug + 'static {
    /// Collect Ed25519-signed proximity witness receipts for `subject` anchored at `epoch_cid`.
    fn collect_witnesses(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError>;
}

/// Live multi-node QUIC `WitnessProvider` that concurrently collects real Ed25519-signed
/// `SignedWitnessReceipt`s from `>= k` peer witness `DaemonNode`s over `DAEMON_WITNESS_ALPN`.
///
/// The presenter holds ONLY its own QUIC `Endpoint` identity and zero witness private keys.
pub struct QuicWitnessProvider {
    endpoint: Endpoint,
    witness_peers: Vec<EndpointAddr>,
    quorum_k: usize,
    per_peer_timeout: Duration,
    expected_registry: Option<Arc<KeyRegistry>>,
    nonce_counter: AtomicU64,
    runtime: tokio::runtime::Handle,
}

impl fmt::Debug for QuicWitnessProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicWitnessProvider")
            .field("peer_count", &self.witness_peers.len())
            .field("quorum_k", &self.quorum_k)
            .field("per_peer_timeout", &self.per_peer_timeout)
            .finish()
    }
}

impl QuicWitnessProvider {
    /// Construct a live QUIC witness collector targeting `witness_peers` with quorum threshold `quorum_k`.
    ///
    /// Must be constructed inside a Tokio runtime (captures `tokio::runtime::Handle::current()`).
    #[must_use]
    pub fn new(endpoint: Endpoint, witness_peers: Vec<EndpointAddr>, quorum_k: usize) -> Self {
        Self {
            endpoint,
            witness_peers,
            quorum_k,
            per_peer_timeout: Duration::from_secs(3),
            expected_registry: None,
            nonce_counter: AtomicU64::new(1),
            runtime: tokio::runtime::Handle::current(),
        }
    }

    /// Attach a trusted `KeyRegistry` to enforce strict `receipt.body.witness -> peer EndpointId`
    /// binding in addition to QUIC peer Ed25519 + BLAKE3 CID verification.
    #[must_use]
    pub fn with_registry(mut self, registry: KeyRegistry) -> Self {
        self.expected_registry = Some(Arc::new(registry));
        self
    }

    /// Override the per-witness QUIC request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, per_peer_timeout: Duration) -> Self {
        self.per_peer_timeout = per_peer_timeout;
        self
    }

    fn derive_nonce(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
        peer_id: EndpointId,
    ) -> [u8; 16] {
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"daemon-mesh/witness-nonce/v1");
        hasher.update(&subject.to_le_bytes());
        hasher.update(epoch_cid.as_bytes());
        hasher.update(&now.to_le_bytes());
        hasher.update(peer_id.as_bytes());
        hasher.update(&seq.to_le_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&digest.as_bytes()[..16]);
        nonce
    }

    /// Concurrently collect live signed witness receipts from `>= quorum_k` peer witness nodes
    /// over `DAEMON_WITNESS_ALPN`.
    pub async fn collect_witnesses_async(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError> {
        let mut tasks = JoinSet::new();
        for peer in &self.witness_peers {
            let endpoint = self.endpoint.clone();
            let peer_addr = peer.clone();
            let peer_id = peer_addr.id;
            let expected_registry = self.expected_registry.clone();
            let nonce = self.derive_nonce(subject, epoch_cid, now, peer_id);
            let challenge = WitnessChallenge::new(subject, nonce, epoch_cid, now);
            let per_peer_timeout = self.per_peer_timeout;

            tasks.spawn(async move {
                let (resp, _close) =
                    request_witness_over_quic(&endpoint, peer_addr, challenge, per_peer_timeout)
                        .await?;
                match resp {
                    WitnessResponse::Receipt {
                        nonce: echoed_nonce,
                        receipt,
                    } => {
                        if echoed_nonce != challenge.nonce {
                            return Err(WitnessError::InvalidResponse(
                                "witness response nonce mismatch".to_owned(),
                            ));
                        }
                        if receipt.body.subject != subject || receipt.body.epoch_cid != epoch_cid {
                            return Err(WitnessError::InvalidResponse(
                                "witness receipt subject or epoch_cid mismatch".to_owned(),
                            ));
                        }
                        let peer_vk = VerifyingKey::from_bytes(peer_id.as_bytes()).map_err(
                            |err| {
                                WitnessError::InvalidResponse(format!(
                                    "invalid witness EndpointId Ed25519 key: {err}"
                                ))
                            },
                        )?;
                        if let Some(reg) = &expected_registry {
                            let did_matches_peer = reg
                                .get(receipt.body.witness)
                                .is_some_and(|vk| vk.as_bytes() == peer_id.as_bytes());
                            if !did_matches_peer {
                                return Err(WitnessError::InvalidResponse(format!(
                                    "witness DID {} does not match authenticated QUIC peer {}",
                                    receipt.body.witness,
                                    peer_id.fmt_short()
                                )));
                            }
                        }
                        let mut peer_reg = KeyRegistry::new();
                        peer_reg.register(receipt.body.witness, peer_vk);
                        receipt.verify_with_registry(&peer_reg).map_err(|err| {
                            WitnessError::InvalidResponse(format!(
                                "witness receipt signature/CID verification failed for peer {}: {err}",
                                peer_id.fmt_short()
                            ))
                        })?;
                        Ok(receipt)
                    }
                    WitnessResponse::Rejected { code, reason } => {
                        Err(WitnessError::Rejected { code, reason })
                    }
                }
            });
        }

        let mut by_witness: BTreeMap<Did, SignedWitnessReceipt> = BTreeMap::new();
        let mut last_error = String::new();
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(receipt)) => {
                    by_witness.entry(receipt.body.witness).or_insert(receipt);
                }
                Ok(Err(err)) => {
                    last_error = err.to_string();
                    debug!(error = %last_error, "witness peer failed or rejected challenge");
                }
                Err(join_err) => {
                    last_error = format!("task join error: {join_err}");
                }
            }
        }

        if by_witness.len() < self.quorum_k {
            return Err(WitnessError::InsufficientQuorum {
                collected: by_witness.len(),
                required: self.quorum_k,
                detail: last_error,
            });
        }

        Ok(by_witness.into_values().collect())
    }
}

impl WitnessProvider for QuicWitnessProvider {
    fn collect_witnesses(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| {
                self.runtime
                    .block_on(self.collect_witnesses_async(subject, epoch_cid, now))
            })
        } else {
            self.runtime
                .block_on(self.collect_witnesses_async(subject, epoch_cid, now))
        }
    }
}

/// Deterministic loopback `WitnessProvider` backed strictly by `BTreeMap`.
#[derive(Debug, Default, Clone)]
pub struct LoopbackWitnessProvider {
    witnesses: BTreeMap<Did, (DaemonKeypair, DistanceCm)>,
}

impl LoopbackWitnessProvider {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            witnesses: BTreeMap::new(),
        }
    }

    /// Register a witness keypair and deterministic simulated distance in centimeters.
    pub fn add_witness(&mut self, keypair: DaemonKeypair, distance_cm: DistanceCm) {
        self.witnesses.insert(keypair.did(), (keypair, distance_cm));
    }

    /// Remove a witness DID from the loopback set.
    pub fn remove_witness(&mut self, did: Did) {
        self.witnesses.remove(&did);
    }
}

impl WitnessProvider for LoopbackWitnessProvider {
    fn collect_witnesses(
        &self,
        subject: Did,
        epoch_cid: Cid,
        now: Timestamp,
    ) -> Result<Vec<SignedWitnessReceipt>, WitnessError> {
        let mut receipts = Vec::with_capacity(self.witnesses.len());
        for (&witness_did, (kp, distance_cm)) in &self.witnesses {
            let receipt = SignedWitnessReceipt::sign(
                kp,
                WitnessReceiptBody {
                    witness: witness_did,
                    subject,
                    epoch_cid,
                    distance_cm: *distance_cm,
                    timestamp: now,
                },
            )?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }
}
