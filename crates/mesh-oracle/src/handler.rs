//! Live P2P QUIC `OracleHandler` (`DAEMON_ORACLE_ALPN`) and pooled concurrent
//! K-of-N observation collectors (`collect_oracle_quorum` and
//! `collect_oracle_quorum_with_clock`, which samples the clock post-RPC to avoid
//! second-boundary future-timestamp races).

use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr};
use mesh_iroh::pool::QuicConnectionPool;
use mesh_iroh::witness::Clock;
use serde::{Deserialize, Serialize};
use sim_core::{DaemonKeypair, Did, KeyRegistry, NodeState, Timestamp, from_dag_cbor, to_dag_cbor};
use tokio::time::timeout;
use tracing::debug;

use crate::consensus::{
    AggregationOutcome, ObservationValue, OracleError, OracleObservationBody, OracleQuorumPolicy,
    SignedOracleObservation, aggregate_quorum_report,
};

/// ALPN identifier for live peer-to-peer K-of-N oracle observation RPCs over Iroh QUIC.
pub const DAEMON_ORACLE_ALPN: &[u8] = b"/sneed-daemon/oracle-cbor/1";

/// Strict upper bound in bytes for any single framed request or response on `DAEMON_ORACLE_ALPN`.
pub const MAX_ORACLE_FRAME_BYTES: usize = 2048;

/// Wire tag for [`OracleRequest`] frames on `DAEMON_ORACLE_ALPN`.
pub const TAG_ORACLE_REQUEST: u8 = 0x20;

/// Wire tag for [`OracleResponse`] frames on `DAEMON_ORACLE_ALPN`.
pub const TAG_ORACLE_RESPONSE: u8 = 0x21;

const ORACLE_FRAME_HEADER_BYTES: usize = 3;

/// Pluggable local observation source backing an [`OracleHandler`] node.
pub trait ObservationProvider: Send + Sync + fmt::Debug {
    /// Sample the current deterministic observation for `(feed_id, round)`.
    fn observe(&self, feed_id: &str, round: u64) -> Result<ObservationValue, OracleError>;
}

/// Deterministic in-memory [`ObservationProvider`] backed strictly by `BTreeMap`.
#[derive(Debug, Default, Clone)]
pub struct StaticObservationProvider {
    feeds: BTreeMap<String, ObservationValue>,
}

impl StaticObservationProvider {
    /// Construct an empty [`StaticObservationProvider`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            feeds: BTreeMap::new(),
        }
    }

    /// Insert or update the static observation returned for `feed_id`.
    pub fn insert(&mut self, feed_id: impl Into<String>, value: ObservationValue) {
        self.feeds.insert(feed_id.into(), value);
    }
}

impl ObservationProvider for StaticObservationProvider {
    fn observe(&self, feed_id: &str, _round: u64) -> Result<ObservationValue, OracleError> {
        self.feeds
            .get(feed_id)
            .copied()
            .ok_or_else(|| OracleError::UnknownFeed(feed_id.to_owned()))
    }
}

/// Request sent by an aggregator to an oracle node over `DAEMON_ORACLE_ALPN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleRequest {
    pub feed_id: String,
    pub round: u64,
}

/// Response returned by an oracle node over `DAEMON_ORACLE_ALPN`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum OracleResponse {
    Observation {
        observation: SignedOracleObservation,
    },
    Error {
        code: u32,
        reason: String,
    },
}

async fn write_oracle_frame(
    send: &mut SendStream,
    tag: u8,
    payload: &[u8],
) -> Result<(), OracleError> {
    let total_len = ORACLE_FRAME_HEADER_BYTES.saturating_add(payload.len());
    if total_len > MAX_ORACLE_FRAME_BYTES {
        return Err(OracleError::InvalidFrame(format!(
            "oracle frame size {total_len} exceeds MAX_ORACLE_FRAME_BYTES ({MAX_ORACLE_FRAME_BYTES})"
        )));
    }
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        OracleError::InvalidFrame(format!(
            "oracle payload length {} overflows u16",
            payload.len()
        ))
    })?;
    let mut header = [0u8; ORACLE_FRAME_HEADER_BYTES];
    header[0] = tag;
    header[1..3].copy_from_slice(&payload_len.to_be_bytes());
    send.write_all(&header)
        .await
        .map_err(|e| OracleError::Transport(format!("write oracle header failed: {e}")))?;
    if !payload.is_empty() {
        send.write_all(payload)
            .await
            .map_err(|e| OracleError::Transport(format!("write oracle payload failed: {e}")))?;
    }
    Ok(())
}

async fn read_oracle_frame(recv: &mut RecvStream) -> Result<(u8, Vec<u8>), OracleError> {
    let mut header = [0u8; ORACLE_FRAME_HEADER_BYTES];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| OracleError::Transport(format!("read oracle header failed: {e}")))?;
    let tag = header[0];
    let payload_len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    let total_len = ORACLE_FRAME_HEADER_BYTES.saturating_add(payload_len);
    if total_len > MAX_ORACLE_FRAME_BYTES {
        return Err(OracleError::InvalidFrame(format!(
            "incoming oracle frame size {total_len} exceeds MAX_ORACLE_FRAME_BYTES ({MAX_ORACLE_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| OracleError::Transport(format!("read oracle payload failed: {e}")))?;
    }
    Ok((tag, payload))
}

/// Multi-stream Iroh `ProtocolHandler` serving signed oracle observations on `DAEMON_ORACLE_ALPN`.
#[derive(Clone)]
pub struct OracleHandler {
    keypair: DaemonKeypair,
    clock: Arc<dyn Clock>,
    provider: Arc<dyn ObservationProvider>,
}

impl fmt::Debug for OracleHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OracleHandler")
            .field("did", &self.keypair.did())
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl OracleHandler {
    /// Construct a new [`OracleHandler`] signing observations with `keypair` and timestamping
    /// them with `clock`.
    #[must_use]
    pub fn new(
        keypair: DaemonKeypair,
        clock: Arc<dyn Clock>,
        provider: Arc<dyn ObservationProvider>,
    ) -> Self {
        Self {
            keypair,
            clock,
            provider,
        }
    }

    /// Return the oracle node's signing [`Did`].
    #[must_use]
    pub const fn did(&self) -> Did {
        self.keypair.did()
    }
}

impl ProtocolHandler for OracleHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => break,
            };

            let resp = match read_oracle_frame(&mut recv).await {
                Ok((TAG_ORACLE_REQUEST, payload)) => match from_dag_cbor::<OracleRequest>(&payload)
                {
                    Ok(req) => match self.provider.observe(&req.feed_id, req.round) {
                        Ok(value) => {
                            let body = OracleObservationBody {
                                feed_id: req.feed_id,
                                round: req.round,
                                oracle_did: self.keypair.did(),
                                observed_at: self.clock.now_unix_secs(),
                                value,
                            };
                            match SignedOracleObservation::sign(&self.keypair, body) {
                                Ok(observation) => OracleResponse::Observation { observation },
                                Err(err) => OracleResponse::Error {
                                    code: 500,
                                    reason: format!("sign-error: {err}"),
                                },
                            }
                        }
                        Err(OracleError::UnknownFeed(feed)) => OracleResponse::Error {
                            code: 404,
                            reason: format!("unknown-feed: {feed}"),
                        },
                        Err(err) => OracleResponse::Error {
                            code: 503,
                            reason: err.to_string(),
                        },
                    },
                    Err(err) => OracleResponse::Error {
                        code: 400,
                        reason: format!("request-cbor-decode-error: {err}"),
                    },
                },
                Ok((tag, _)) => OracleResponse::Error {
                    code: 400,
                    reason: format!("unexpected-oracle-tag-0x{tag:02x}"),
                },
                Err(err) => {
                    debug!(error = %err, "rejected malformed oracle request frame");
                    OracleResponse::Error {
                        code: 400,
                        reason: format!("frame-read-error: {err}"),
                    }
                }
            };

            if let Ok(encoded) = to_dag_cbor(&resp) {
                let _ = write_oracle_frame(&mut send, TAG_ORACLE_RESPONSE, &encoded).await;
            }
            let _ = send.finish();
        }
        Ok(())
    }
}

/// Request a single [`SignedOracleObservation`] from `peer` over a pooled `DAEMON_ORACLE_ALPN`
/// QUIC connection, keeping healthy connections open and evicting on error or timeout.
pub async fn request_oracle_observation(
    endpoint: &Endpoint,
    pool: &QuicConnectionPool,
    peer: EndpointAddr,
    feed_id: &str,
    round: u64,
    rpc_timeout: Duration,
) -> Result<SignedOracleObservation, OracleError> {
    let peer_id = peer.id;
    let req = OracleRequest {
        feed_id: feed_id.to_owned(),
        round,
    };
    let payload = to_dag_cbor(&req)?;

    let outcome = timeout(rpc_timeout, async {
        let (_conn, mut send, mut recv) = pool
            .open_bi(endpoint, peer, DAEMON_ORACLE_ALPN)
            .await
            .map_err(OracleError::Transport)?;

        write_oracle_frame(&mut send, TAG_ORACLE_REQUEST, &payload).await?;
        let _ = send.finish();

        let (tag, resp_payload) = read_oracle_frame(&mut recv).await?;
        if tag != TAG_ORACLE_RESPONSE {
            return Err(OracleError::InvalidFrame(format!(
                "expected oracle response tag 0x{TAG_ORACLE_RESPONSE:02x}, got 0x{tag:02x}"
            )));
        }

        let resp: OracleResponse = from_dag_cbor(&resp_payload)?;
        match resp {
            OracleResponse::Observation { observation } => Ok(observation),
            OracleResponse::Error { code, reason } => {
                if code == 404 {
                    Err(OracleError::UnknownFeed(reason))
                } else {
                    Err(OracleError::InvalidFrame(format!(
                        "oracle peer error (code {code}): {reason}"
                    )))
                }
            }
        }
    })
    .await;

    match outcome {
        Ok(Ok(obs)) => Ok(obs),
        Ok(Err(err)) => {
            if !matches!(err, OracleError::UnknownFeed(_)) {
                pool.evict(peer_id, DAEMON_ORACLE_ALPN);
            }
            Err(err)
        }
        Err(_) => {
            pool.evict(peer_id, DAEMON_ORACLE_ALPN);
            Err(OracleError::Timeout(format!(
                "oracle peer {} timed out after {:?}",
                peer_id.fmt_short(),
                rpc_timeout
            )))
        }
    }
}

type BoxedPeerFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

async fn poll_all_concurrent<'a, T>(futures: Vec<BoxedPeerFuture<'a, T>>) -> Vec<T> {
    let mut pending: Vec<Option<BoxedPeerFuture<'a, T>>> = futures.into_iter().map(Some).collect();
    let mut results: Vec<Option<T>> = (0..pending.len()).map(|_| None).collect();

    poll_fn(|cx| {
        let mut remaining = 0usize;
        for (slot, out) in pending.iter_mut().zip(results.iter_mut()) {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        *out = Some(val);
                        *slot = None;
                    }
                    Poll::Pending => {
                        remaining += 1;
                    }
                }
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;

    results.into_iter().flatten().collect()
}

async fn fetch_oracle_observations(
    endpoint: &Endpoint,
    pool: &QuicConnectionPool,
    peers: &[EndpointAddr],
    feed_id: &str,
    round: u64,
    rpc_timeout: Duration,
) -> (Vec<SignedOracleObservation>, usize) {
    let futures: Vec<BoxedPeerFuture<'_, Result<SignedOracleObservation, OracleError>>> = peers
        .iter()
        .cloned()
        .map(|peer| {
            Box::pin(request_oracle_observation(
                endpoint,
                pool,
                peer,
                feed_id,
                round,
                rpc_timeout,
            )) as BoxedPeerFuture<'_, _>
        })
        .collect();

    let responses = poll_all_concurrent(futures).await;
    let mut collected: Vec<SignedOracleObservation> = Vec::with_capacity(responses.len());
    let mut rpc_failures: usize = 0;

    for res in responses {
        match res {
            Ok(obs) => collected.push(obs),
            Err(err) => {
                debug!(error = %err, "oracle peer RPC failed");
                rpc_failures = rpc_failures.saturating_add(1);
            }
        }
    }

    (collected, rpc_failures)
}

/// Concurrently query all `peers` over `pool` (`DAEMON_ORACLE_ALPN`) and aggregate their
/// signed observations into a verified K-of-N [`AggregationOutcome`].
#[allow(clippy::too_many_arguments)]
pub async fn collect_oracle_quorum(
    endpoint: &Endpoint,
    pool: &QuicConnectionPool,
    peers: &[EndpointAddr],
    feed_id: &str,
    round: u64,
    rpc_timeout: Duration,
    registry: &KeyRegistry,
    state: &NodeState,
    now: Timestamp,
    policy: &OracleQuorumPolicy,
) -> Result<AggregationOutcome, OracleError> {
    let (collected, rpc_failures) =
        fetch_oracle_observations(endpoint, pool, peers, feed_id, round, rpc_timeout).await;

    let mut outcome =
        aggregate_quorum_report(feed_id, round, &collected, registry, state, now, policy)?;
    outcome.rejected_count = outcome.rejected_count.saturating_add(rpc_failures);
    Ok(outcome)
}

/// Concurrently query all `peers` over `pool` (`DAEMON_ORACLE_ALPN`), then sample `clock`
/// **after** all peer RPCs finish before aggregating into a verified K-of-N
/// [`AggregationOutcome`].
///
/// Sampling `now` post-RPC prevents false future-timestamp rejections when a live wall clock
/// crosses a 1-second boundary between request dispatch and peer observation signing.
#[allow(clippy::too_many_arguments)]
pub async fn collect_oracle_quorum_with_clock(
    endpoint: &Endpoint,
    pool: &QuicConnectionPool,
    peers: &[EndpointAddr],
    feed_id: &str,
    round: u64,
    rpc_timeout: Duration,
    registry: &KeyRegistry,
    state: &NodeState,
    clock: &dyn Clock,
    policy: &OracleQuorumPolicy,
) -> Result<AggregationOutcome, OracleError> {
    let (collected, rpc_failures) =
        fetch_oracle_observations(endpoint, pool, peers, feed_id, round, rpc_timeout).await;
    let now = clock.now_unix_secs();

    let mut outcome =
        aggregate_quorum_report(feed_id, round, &collected, registry, state, now, policy)?;
    outcome.rejected_count = outcome.rejected_count.saturating_add(rpc_failures);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use iroh::address_lookup::MemoryLookup;
    use iroh::protocol::Router;
    use mesh_iroh::transport::{TransportMode, bind_offline_endpoint};
    use mesh_iroh::witness::VirtualClock;

    use super::*;

    const NOW: Timestamp = 1_700_000_500;
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn oracle_seed(did: Did) -> [u8; 32] {
        let mut input = [0u8; 9];
        input[..8].copy_from_slice(&did.to_le_bytes());
        input[8] = 0x51;
        *blake3::hash(&input).as_bytes()
    }

    async fn spawn_oracle_router_with_clock(
        did: Did,
        value: ObservationValue,
        lookup: &MemoryLookup,
        clock: Arc<dyn Clock>,
    ) -> (DaemonKeypair, Router) {
        let seed = oracle_seed(did);
        let kp = DaemonKeypair::from_seed(did, seed);
        let bound = bind_offline_endpoint(
            SecretKey::from_bytes(&seed),
            TransportMode::loopback_with(lookup.clone()),
            None,
        )
        .await
        .expect("bind offline oracle endpoint");
        lookup.add_endpoint_info(bound.endpoint.addr());

        let mut provider = StaticObservationProvider::new();
        provider.insert("btc-usd-cents", value);
        let handler = OracleHandler::new(kp.clone(), clock, Arc::new(provider));
        let router = Router::builder(bound.endpoint)
            .accept(DAEMON_ORACLE_ALPN, handler)
            .spawn();
        (kp, router)
    }

    async fn spawn_oracle_router(
        did: Did,
        value: ObservationValue,
        lookup: &MemoryLookup,
    ) -> (DaemonKeypair, Router) {
        spawn_oracle_router_with_clock(did, value, lookup, Arc::new(VirtualClock::new(NOW))).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_three_peer_quic_collect_oracle_quorum_reuses_pool() {
        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let (kp1, r1) =
                spawn_oracle_router(701, ObservationValue::ScaledInt(64_100), &lookup).await;
            let (kp2, r2) =
                spawn_oracle_router(702, ObservationValue::ScaledInt(64_120), &lookup).await;
            let (kp3, r3) =
                spawn_oracle_router(703, ObservationValue::ScaledInt(64_140), &lookup).await;

            let client_bound = bind_offline_endpoint(
                SecretKey::from_bytes(&oracle_seed(799)),
                TransportMode::loopback_with(lookup.clone()),
                None,
            )
            .await
            .expect("bind offline client endpoint");
            lookup.add_endpoint_info(client_bound.endpoint.addr());
            let client = Router::builder(client_bound.endpoint).spawn();

            let mut registry = KeyRegistry::new();
            registry.register(kp1.did(), kp1.verifying_key());
            registry.register(kp2.did(), kp2.verifying_key());
            registry.register(kp3.did(), kp3.verifying_key());
            let state = NodeState {
                local_clock: NOW,
                revoked_cids: Vec::new(),
                revoked_dids: Vec::new(),
                trusted_witnesses: Vec::new(),
                trusted_authenticators: Vec::new(),
                known_epochs: Vec::new(),
                equivocators: Vec::new(),
                quorum_k: 2,
                max_chain_depth: 4,
                radius_cm: 200,
                max_witness_age_sec: 30,
                max_presence_age_sec: 30,
                active_root_epoch: 0,
                active_manifest_hash: sim_core::Hash::ZERO,
                active_successor_commitment: sim_core::Hash::ZERO,
                root_equivocated: false,
                recovery_pending: false,
                recovery_start_epoch: 0,
                recovery_delay_epochs: sim_core::DEFAULT_RECOVERY_DELAY_EPOCHS,
                current_checkpoint_epoch: 0,
                last_veto_epoch: None,
                veto_cooldown_epochs: sim_core::DEFAULT_VETO_COOLDOWN_EPOCHS,
                known_root_manifests: Vec::new(),
            };

            let peers = vec![
                r1.endpoint().addr(),
                r2.endpoint().addr(),
                r3.endpoint().addr(),
            ];
            let pool = QuicConnectionPool::new();
            let policy = OracleQuorumPolicy {
                quorum_k: 3,
                max_age_sec: 30,
                max_dispersion: 100,
            };

            // Round 1: cold QUIC connects to all 3 peers concurrently.
            let out1 = collect_oracle_quorum(
                client.endpoint(),
                &pool,
                &peers,
                "btc-usd-cents",
                1,
                Duration::from_secs(3),
                &registry,
                &state,
                NOW,
                &policy,
            )
            .await
            .expect("round 1 quorum");
            assert!(out1.equivocations.is_empty());
            assert_eq!(out1.rejected_count, 0);
            let rep1 = out1.report.expect("round 1 report");
            assert_eq!(rep1.scaled_int_value(), Some(64_120));
            assert_eq!(rep1.signer_dids, vec![701, 702, 703]);
            rep1.verify(&registry, &state, NOW, &policy)
                .expect("verify round 1 report");
            assert_eq!(pool.connect_count(), 3);
            assert_eq!(pool.reuse_count(), 0);

            // Round 2: reuses all 3 pooled QUIC connections via multi-stream OracleHandler::accept!
            let out2 = collect_oracle_quorum(
                client.endpoint(),
                &pool,
                &peers,
                "btc-usd-cents",
                2,
                Duration::from_secs(3),
                &registry,
                &state,
                NOW,
                &policy,
            )
            .await
            .expect("round 2 quorum");
            let rep2 = out2.report.expect("round 2 report");
            assert_eq!(rep2.round, 2);
            assert_eq!(rep2.scaled_int_value(), Some(64_120));
            assert_eq!(pool.connect_count(), 3);
            assert_eq!(pool.reuse_count(), 3);

            pool.close_all(0, b"done");
            client.shutdown().await.expect("shutdown client");
            r1.shutdown().await.expect("shutdown r1");
            r2.shutdown().await.expect("shutdown r2");
            r3.shutdown().await.expect("shutdown r3");
        })
        .await
        .expect("loopback oracle quorum test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn collect_oracle_quorum_with_clock_handles_wall_clock_tick_during_rpc() {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Debug)]
        struct TickingClock(AtomicU64);

        impl Clock for TickingClock {
            fn now_unix_secs(&self) -> Timestamp {
                self.0.fetch_add(1, Ordering::SeqCst)
            }
        }

        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let clock: Arc<dyn Clock> = Arc::new(TickingClock(AtomicU64::new(NOW)));

            let (kp1, r1) = spawn_oracle_router_with_clock(
                711,
                ObservationValue::ScaledInt(1000),
                &lookup,
                Arc::clone(&clock),
            )
            .await;
            let (kp2, r2) = spawn_oracle_router_with_clock(
                712,
                ObservationValue::ScaledInt(1005),
                &lookup,
                Arc::clone(&clock),
            )
            .await;

            let mut registry = KeyRegistry::new();
            registry.register(kp1.did(), kp1.verifying_key());
            registry.register(kp2.did(), kp2.verifying_key());
            let state = NodeState {
                local_clock: NOW,
                revoked_cids: Vec::new(),
                revoked_dids: Vec::new(),
                trusted_witnesses: Vec::new(),
                trusted_authenticators: Vec::new(),
                known_epochs: Vec::new(),
                equivocators: Vec::new(),
                quorum_k: 2,
                max_chain_depth: 4,
                radius_cm: 200,
                max_witness_age_sec: 30,
                max_presence_age_sec: 30,
                active_root_epoch: 0,
                active_manifest_hash: sim_core::Hash::ZERO,
                active_successor_commitment: sim_core::Hash::ZERO,
                root_equivocated: false,
                recovery_pending: false,
                recovery_start_epoch: 0,
                recovery_delay_epochs: sim_core::DEFAULT_RECOVERY_DELAY_EPOCHS,
                current_checkpoint_epoch: 0,
                last_veto_epoch: None,
                veto_cooldown_epochs: sim_core::DEFAULT_VETO_COOLDOWN_EPOCHS,
                known_root_manifests: Vec::new(),
            };

            let client_bound = bind_offline_endpoint(
                SecretKey::from_bytes(&oracle_seed(798)),
                TransportMode::loopback_with(lookup.clone()),
                None,
            )
            .await
            .expect("bind client");
            lookup.add_endpoint_info(client_bound.endpoint.addr());
            let client = Router::builder(client_bound.endpoint).spawn();

            let pool = QuicConnectionPool::new();
            let policy = OracleQuorumPolicy {
                quorum_k: 2,
                max_age_sec: 60,
                max_dispersion: 50,
            };

            // Pre-RPC timestamp is NOW; peers will sign at NOW+1 and NOW+2 as the clock ticks.
            let pre_rpc_now = clock.now_unix_secs();
            assert_eq!(pre_rpc_now, NOW);

            let out = collect_oracle_quorum_with_clock(
                client.endpoint(),
                &pool,
                &[r1.endpoint().addr(), r2.endpoint().addr()],
                "btc-usd-cents",
                1,
                Duration::from_secs(3),
                &registry,
                &state,
                clock.as_ref(),
                &policy,
            )
            .await
            .expect("quorum with ticking clock");
            assert_eq!(out.rejected_count, 0);
            let rep = out
                .report
                .expect("post-RPC clock sampling must accept observations across second boundary");
            assert_eq!(rep.scaled_int_value(), Some(1002));
            let verified_at = clock.now_unix_secs();
            rep.verify(&registry, &state, verified_at, &policy)
                .expect("verify report at post-RPC timestamp");

            pool.close_all(0, b"done");
            client.shutdown().await.expect("shutdown client");
            r1.shutdown().await.expect("shutdown r1");
            r2.shutdown().await.expect("shutdown r2");
        })
        .await
        .expect("ticking clock oracle test timed out");
    }
}
