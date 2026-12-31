//! Live multi-node QUIC proximity witness protocol (`DAEMON_WITNESS_ALPN`),
//! `RangingSensor` HAL seam (including pure-integer [`MorseFilteredRangingSensor`] with
//! bounded LRU peer tracking and 3-sample discrete Morse glitch quarantine),
//! `WitnessProvider`, and injectable `Clock` boundary.
//!
//! Isolates ONLY the thin physical distance-measurement sensor behind `RangingSensor`,
//! while witness challenge/receipt exchange, channel binding, and Ed25519 signing execute
//! over live peer-to-peer QUIC streams using each witness node's own private key.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use iroh::endpoint::{Connection, ConnectionError};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use mesh_codec::session::{
    WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine, WitnessSessionState,
};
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
    CHANNEL_BINDING_CLOSE_CODE, CHANNEL_BINDING_CLOSE_REASON, SessionBinding, SharedDaemonContext,
};
use crate::pq_transport::is_pq_kem_negotiated;
use crate::wire::{MAX_FRAME_BYTES, WireFrameError, read_raw_tagged_frame, write_raw_tagged_frame};

/// ALPN identifier for live peer-to-peer proximity witness attestation over Iroh QUIC.
pub const DAEMON_WITNESS_ALPN: &[u8] = b"/sneed-daemon/witness-cbor/1";

/// Leading wire tag for `WitnessChallenge` frames on `DAEMON_WITNESS_ALPN`.
pub const TAG_WITNESS_CHALLENGE: u8 = 0x10;

/// Leading wire tag for `WitnessResponse` frames on `DAEMON_WITNESS_ALPN`.
pub const TAG_WITNESS_RESPONSE: u8 = 0x11;

/// Leading wire tag for `WitnessEchoChallenge` frames (Step 2a: witness -> presenter).
pub const TAG_WITNESS_ECHO_CHALLENGE: u8 = 0x12;

/// Leading wire tag for `WitnessEchoResponse` frames (Step 2b: presenter -> witness).
pub const TAG_WITNESS_ECHO_RESPONSE: u8 = 0x13;

/// Default upper bound on timed nonce-echo round-trip latency in nanoseconds (500 ms).
pub const DEFAULT_MAX_BOUND_RTT_NS: u64 = 500_000_000;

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
    #[error("distance-bounding nonce-echo RTT {rtt_ns} ns exceeded bound {max_bound_rtt_ns} ns")]
    BoundTimeout { rtt_ns: u64, max_bound_rtt_ns: u64 },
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

/// Default base jump innovation threshold in centimeters for [`IntegerMorseRangeConfig`].
pub const DEFAULT_MORSE_RANGE_BASE_JUMP_CM: u32 = 40;

/// Default maximum physical approach/departure velocity in cm/s (`200 cm/s = 2.0 m/s`).
pub const DEFAULT_MORSE_RANGE_MAX_VELOCITY_CM_PER_S: u32 = 200;

/// Default inter-arrival ranging period in milliseconds (`100 ms = 10 Hz`).
pub const DEFAULT_MORSE_RANGE_DT_MS: u64 = 100;

/// Default upper cap on inter-arrival `dt_ms` scaling (`500 ms`).
pub const DEFAULT_MORSE_RANGE_MAX_DT_MS: u64 = 500;

/// Default maximum number of distinct peer `EndpointId`s retained in [`MorseFilteredRangingSensor`].
pub const DEFAULT_MORSE_RANGE_MAX_TRACKED_PEERS: usize = 256;

const fn default_morse_range_max_tracked_peers() -> usize {
    DEFAULT_MORSE_RANGE_MAX_TRACKED_PEERS
}

/// Pure-integer 3-point discrete Morse product `I_Morse = (d_curr - d_prev) * (d_curr - d_next)`
/// over `u32` centimeter samples evaluated in `i128` intermediates (mathematically overflow-free).
#[must_use]
pub const fn discrete_morse_range_product_i128(d_prev: u32, d_curr: u32, d_next: u32) -> i128 {
    let delta_minus = (d_curr as i128) - (d_prev as i128);
    let delta_plus = (d_curr as i128) - (d_next as i128);
    delta_minus * delta_plus
}

/// Pure-integer configuration for [`MorseFilteredRangingSensor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegerMorseRangeConfig {
    /// Base single-sample jump threshold in centimeters before `dt_ms` velocity margin.
    pub base_jump_threshold_cm: u32,
    /// Maximum physical velocity in cm/s used for integer `dt_ms` scaling
    /// (`scaled_threshold = base_jump_threshold_cm + (max_velocity_cm_per_s * dt_ms) / 1000`).
    pub max_velocity_cm_per_s: u32,
    /// Default inter-arrival interval in milliseconds when called through `RangingSensor::measure_distance_cm`.
    pub default_dt_ms: u64,
    /// Upper clamp on `dt_ms` so long silent gaps cannot disable spike quarantine.
    pub max_dt_ms: u64,
    /// When `false` (default), a `PendingImpulse` sample holds the prior validated distance.
    /// When `true` (strict 2-sample confirmation mode), a `PendingImpulse` sample fails closed
    /// with `WitnessError::Unavailable("morse-pending-impulse-confirmation")`.
    pub strict_confirmation: bool,
    /// Maximum number of distinct `EndpointId`s tracked simultaneously (clamped `>= 1`;
    /// evicts least-recently-updated peer deterministically when full).
    #[serde(default = "default_morse_range_max_tracked_peers")]
    pub max_tracked_peers: usize,
}

impl Default for IntegerMorseRangeConfig {
    fn default() -> Self {
        Self {
            base_jump_threshold_cm: DEFAULT_MORSE_RANGE_BASE_JUMP_CM,
            max_velocity_cm_per_s: DEFAULT_MORSE_RANGE_MAX_VELOCITY_CM_PER_S,
            default_dt_ms: DEFAULT_MORSE_RANGE_DT_MS,
            max_dt_ms: DEFAULT_MORSE_RANGE_MAX_DT_MS,
            strict_confirmation: false,
            max_tracked_peers: DEFAULT_MORSE_RANGE_MAX_TRACKED_PEERS,
        }
    }
}

impl IntegerMorseRangeConfig {
    /// Compute the pure-integer `dt_ms`-scaled innovation threshold in centimeters.
    #[must_use]
    pub const fn scaled_threshold_cm(&self, dt_ms: u64) -> u64 {
        let effective_dt = if dt_ms == 0 {
            self.default_dt_ms
        } else if self.max_dt_ms > 0 && dt_ms > self.max_dt_ms {
            self.max_dt_ms
        } else {
            dt_ms
        };
        let velocity_margin =
            (self.max_velocity_cm_per_s as u64).saturating_mul(effective_dt) / 1_000;
        (self.base_jump_threshold_cm as u64).saturating_add(velocity_margin)
    }
}

/// Discrete 4-state regime classification emitted by [`IntegerMorseRangeState::step`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MorseRangeRegime {
    /// Sample lies within the `dt_ms`-scaled physical kinematics envelope.
    #[default]
    Nominal,
    /// Sudden single-sample jump quarantined for 1-sample discrete Morse confirmation.
    PendingImpulse,
    /// Follow-up sample confirmed a sustained physical approach/departure step maneuver.
    StepManeuver,
    /// 3-point discrete Morse product `(d_t - d_{t-1}) * (d_t - d_{t+1}) > 0` rejected an
    /// isolated 1-shot NLOS multipath spike returning within threshold of the prior baseline.
    GlintRejected,
}

/// Per-endpoint pure-integer 3-point discrete Morse ranging filter state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegerMorseRangeState {
    pub initialized: bool,
    pub regime: MorseRangeRegime,
    pub validated_cm: u32,
    pub pending_cm: Option<u32>,
    pub pending_dt_ms: u64,
    pub last_i_morse: i128,
    pub total_glints_rejected: u64,
    pub total_step_maneuvers: u64,
}

impl IntegerMorseRangeState {
    /// Advance the pure-integer 3-sample discrete Morse filter with a new centimeter reading
    /// `sample_cm` observed after `dt_ms` milliseconds.
    pub fn step(
        &mut self,
        sample_cm: u32,
        dt_ms: u64,
        config: &IntegerMorseRangeConfig,
    ) -> Result<(u32, MorseRangeRegime), WitnessError> {
        if !self.initialized {
            self.initialized = true;
            self.validated_cm = sample_cm;
            self.pending_cm = None;
            self.pending_dt_ms = dt_ms;
            self.regime = MorseRangeRegime::Nominal;
            self.last_i_morse = 0;
            return Ok((sample_cm, MorseRangeRegime::Nominal));
        }

        let threshold = config.scaled_threshold_cm(dt_ms);
        let threshold_i128 = i128::from(threshold);

        if let Some(d_t) = self.pending_cm.take() {
            let d_tm1 = self.validated_cm;
            let d_tp1 = sample_cm;

            let delta_minus = i128::from(d_t) - i128::from(d_tm1);
            let i_morse = discrete_morse_range_product_i128(d_tm1, d_t, d_tp1);
            self.last_i_morse = i_morse;

            let return_diff = (i128::from(d_tp1) - i128::from(d_tm1)).abs();
            let step_diff = (i128::from(d_tp1) - i128::from(d_t)).abs();
            let same_dir = (i128::from(d_tp1) - i128::from(d_tm1)) * delta_minus > 0;

            if i_morse > 0
                && return_diff <= threshold_i128
                && (!same_dir || return_diff < step_diff)
            {
                self.regime = MorseRangeRegime::GlintRejected;
                self.total_glints_rejected = self.total_glints_rejected.saturating_add(1);
                self.validated_cm = d_tp1;
                return Ok((d_tp1, MorseRangeRegime::GlintRejected));
            }

            if same_dir && step_diff <= threshold_i128 && step_diff <= return_diff {
                self.regime = MorseRangeRegime::StepManeuver;
                self.total_step_maneuvers = self.total_step_maneuvers.saturating_add(1);
                self.validated_cm = d_tp1;
                return Ok((d_tp1, MorseRangeRegime::StepManeuver));
            }

            if return_diff > threshold_i128 {
                // Unconfirmed bipolar glitch or escalating jump: re-arm PendingImpulse on `d_tp1`
                // while holding `validated_cm = d_tm1` unchanged.
                self.pending_cm = Some(d_tp1);
                self.pending_dt_ms = dt_ms;
                self.regime = MorseRangeRegime::PendingImpulse;
                if config.strict_confirmation {
                    return Err(WitnessError::Unavailable(
                        "morse-pending-impulse-confirmation".to_owned(),
                    ));
                }
                return Ok((self.validated_cm, MorseRangeRegime::PendingImpulse));
            }

            self.regime = MorseRangeRegime::Nominal;
            self.validated_cm = d_tp1;
            return Ok((d_tp1, MorseRangeRegime::Nominal));
        }

        let abs_delta = u64::from(sample_cm.abs_diff(self.validated_cm));

        if abs_delta > threshold {
            self.pending_cm = Some(sample_cm);
            self.pending_dt_ms = dt_ms;
            self.regime = MorseRangeRegime::PendingImpulse;
            if config.strict_confirmation {
                return Err(WitnessError::Unavailable(
                    "morse-pending-impulse-confirmation".to_owned(),
                ));
            }
            Ok((self.validated_cm, MorseRangeRegime::PendingImpulse))
        } else {
            self.validated_cm = sample_cm;
            self.regime = MorseRangeRegime::Nominal;
            Ok((sample_cm, MorseRangeRegime::Nominal))
        }
    }
}

#[derive(Debug, Default)]
struct MorseRangePeerTable {
    states: BTreeMap<EndpointId, (u64, IntegerMorseRangeState)>,
    lru_order: BTreeMap<u64, EndpointId>,
    next_seq: u64,
}

impl MorseRangePeerTable {
    const fn new() -> Self {
        Self {
            states: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        if self.next_seq == u64::MAX {
            // Compact sequence numbers deterministically in LRU order to prevent wraparound.
            let ordered_peers: Vec<EndpointId> = self.lru_order.values().copied().collect();
            self.lru_order.clear();
            let mut next = 0u64;
            for peer in ordered_peers {
                if let Some((slot_seq, _)) = self.states.get_mut(&peer) {
                    *slot_seq = next;
                    self.lru_order.insert(next, peer);
                    next += 1;
                }
            }
            self.next_seq = next;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    fn touch_or_insert_mut(
        &mut self,
        peer: EndpointId,
        max_peers: usize,
    ) -> &mut IntegerMorseRangeState {
        let cap = max_peers.max(1);
        let new_seq = self.alloc_seq();

        if let Some((old_seq, _)) = self.states.get(&peer).copied() {
            self.lru_order.remove(&old_seq);
            self.lru_order.insert(new_seq, peer);
            let entry = self
                .states
                .get_mut(&peer)
                .expect("peer verified present in states map");
            entry.0 = new_seq;
            return &mut entry.1;
        }

        while self.states.len() >= cap {
            if let Some((_, oldest_peer)) = self.lru_order.pop_first() {
                self.states.remove(&oldest_peer);
            } else {
                break;
            }
        }

        self.lru_order.insert(new_seq, peer);
        let entry = self
            .states
            .entry(peer)
            .or_insert((new_seq, IntegerMorseRangeState::default()));
        &mut entry.1
    }

    fn get(&self, peer: &EndpointId) -> Option<IntegerMorseRangeState> {
        self.states.get(peer).map(|(_, st)| *st)
    }

    fn remove(&mut self, peer: &EndpointId) {
        if let Some((seq, _)) = self.states.remove(peer) {
            self.lru_order.remove(&seq);
        }
    }

    fn len(&self) -> usize {
        self.states.len()
    }
}

/// Pure-integer `#![forbid(unsafe_code)]` [`RangingSensor`] decorator implementing 3-sample
/// discrete Morse extremum quarantine `(d_t - d_{t-1}) * (d_t - d_{t+1}) > 0` per peer
/// `EndpointId` (backed strictly by bounded `BTreeMap` LRU storage).
///
/// Rejects isolated 1-shot NLOS multipath spikes (`+80..260 cm`) and unconfirmed bipolar/
/// escalating glitches by holding the prior validated distance across `PendingImpulse`
/// deferral (or returning `WitnessError::Unavailable("morse-pending-impulse-confirmation")`
/// in strict confirmation mode), while passing sustained physical approach/departure
/// (`StepManeuver`).
#[derive(Debug)]
pub struct MorseFilteredRangingSensor<S: RangingSensor> {
    inner: S,
    config: IntegerMorseRangeConfig,
    peers: Mutex<MorseRangePeerTable>,
}

impl<S: RangingSensor> MorseFilteredRangingSensor<S> {
    /// Wrap an inner [`RangingSensor`] with explicit [`IntegerMorseRangeConfig`].
    #[must_use]
    pub const fn new(inner: S, config: IntegerMorseRangeConfig) -> Self {
        Self {
            inner,
            config,
            peers: Mutex::new(MorseRangePeerTable::new()),
        }
    }

    /// Wrap an inner [`RangingSensor`] using [`IntegerMorseRangeConfig::default`].
    #[must_use]
    pub fn with_default_config(inner: S) -> Self {
        Self::new(inner, IntegerMorseRangeConfig::default())
    }

    /// Borrow the underlying raw [`RangingSensor`].
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Return the active [`IntegerMorseRangeConfig`].
    #[must_use]
    pub const fn config(&self) -> IntegerMorseRangeConfig {
        self.config
    }

    /// Current number of peers tracked in the bounded LRU table (`<= max_tracked_peers.max(1)`).
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.peers.lock().map(|t| t.len()).unwrap_or(0)
    }

    /// Inspect a snapshot of the per-peer [`IntegerMorseRangeState`], if currently tracked.
    #[must_use]
    pub fn peer_state(&self, peer: &EndpointId) -> Option<IntegerMorseRangeState> {
        self.peers.lock().ok().and_then(|table| table.get(peer))
    }

    /// Clear tracked Morse state for `peer`.
    pub fn reset_peer(&self, peer: &EndpointId) {
        if let Ok(mut table) = self.peers.lock() {
            table.remove(peer);
        }
    }

    /// Measure and Morse-filter peer distance in centimeters using an explicit integer
    /// inter-arrival interval `dt_ms` (in milliseconds).
    pub fn measure_distance_cm_with_dt(
        &self,
        peer: EndpointId,
        dt_ms: u64,
    ) -> Result<u32, WitnessError> {
        let raw_cm = self.inner.measure_distance_cm(peer)?;
        let mut table = self.peers.lock().map_err(|_| {
            WitnessError::Unavailable("morse-ranging-state-lock-poisoned".to_owned())
        })?;
        let entry = table.touch_or_insert_mut(peer, self.config.max_tracked_peers);
        let (filtered_cm, _regime) = entry.step(raw_cm, dt_ms, &self.config)?;
        Ok(filtered_cm)
    }
}

impl<S: RangingSensor> RangingSensor for MorseFilteredRangingSensor<S> {
    fn measure_distance_cm(&self, peer: EndpointId) -> Result<u32, WitnessError> {
        self.measure_distance_cm_with_dt(peer, self.config.default_dt_ms)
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
    /// Construct a canonical `WitnessChallenge` binding `epoch_hash = Hash::from(epoch_cid)`.
    #[must_use]
    pub const fn new(subject: Did, nonce: [u8; 16], epoch_cid: Cid, timestamp: Timestamp) -> Self {
        Self {
            subject,
            nonce,
            epoch_cid,
            epoch_hash: Hash(epoch_cid.0),
            timestamp,
        }
    }
}

/// Step 2a distance-bounding echo challenge emitted by the witness immediately before
/// starting its monotonic RTT timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessEchoChallenge {
    #[serde(with = "serde_bytes_16")]
    pub echo_nonce: [u8; 16],
}

/// Step 2b distance-bounding echo response returned immediately by the presenter on the
/// same bidirectional QUIC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessEchoResponse {
    #[serde(with = "serde_bytes_16")]
    pub echo_nonce: [u8; 16],
}

/// Pure distance-bounding RTT check enforcing `rtt_ns <= max_bound_rtt_ns`.
pub const fn enforce_distance_bound(
    rtt_ns: u64,
    max_bound_rtt_ns: u64,
) -> Result<(), WitnessError> {
    if rtt_ns <= max_bound_rtt_ns {
        Ok(())
    } else {
        Err(WitnessError::BoundTimeout {
            rtt_ns,
            max_bound_rtt_ns,
        })
    }
}

/// Response returned by a witness `DaemonNode` over `DAEMON_WITNESS_ALPN`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum WitnessResponse {
    /// Witness verified channel binding, enforced distance-bounding RTT, ranged the peer,
    /// and signed a receipt with its own key.
    Receipt {
        #[serde(with = "serde_bytes_16")]
        nonce: [u8; 16],
        receipt: SignedWitnessReceipt,
    },
    /// Witness rejected the exchange because timed nonce-echo RTT exceeded `max_bound_rtt_ns`.
    BoundTimeout { rtt_ns: u64, max_bound_rtt_ns: u64 },
    /// Witness rejected the challenge fail-closed (e.g., `403 channel-binding-mismatch`).
    Rejected { code: u32, reason: String },
}

/// Live QUIC `ProtocolHandler` registered on every `DaemonNode` for `DAEMON_WITNESS_ALPN`.
#[derive(Clone)]
pub struct WitnessHandler {
    keypair: DaemonKeypair,
    ctx: SharedDaemonContext,
    ranging_sensor: Arc<dyn RangingSensor>,
    max_bound_rtt_ns: u64,
    echo_secret: [u8; 32],
    echo_counter: Arc<AtomicU64>,
}

impl fmt::Debug for WitnessHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessHandler")
            .field("did", &self.keypair.did())
            .field("max_bound_rtt_ns", &self.max_bound_rtt_ns)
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
        Self::with_max_bound_rtt_ns(keypair, ctx, ranging_sensor, DEFAULT_MAX_BOUND_RTT_NS)
    }

    /// Construct a `WitnessHandler` enforcing an explicit timed nonce-echo RTT upper bound.
    #[must_use]
    pub fn with_max_bound_rtt_ns(
        keypair: DaemonKeypair,
        ctx: SharedDaemonContext,
        ranging_sensor: Arc<dyn RangingSensor>,
        max_bound_rtt_ns: u64,
    ) -> Self {
        let mut seed_material = Vec::with_capacity(48);
        seed_material.extend_from_slice(&keypair.did().to_le_bytes());
        seed_material.extend_from_slice(&keypair.public_key_bytes());
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        seed_material.extend_from_slice(&nanos.to_le_bytes());
        let echo_secret = blake3::derive_key("daemon-mesh/witness-echo-secret/v1", &seed_material);
        Self {
            keypair,
            ctx,
            ranging_sensor,
            max_bound_rtt_ns,
            echo_secret,
            echo_counter: Arc::new(AtomicU64::new(1)),
        }
    }

    fn next_echo_nonce(
        &self,
        challenge: &WitnessChallenge,
        binding: &SessionBinding,
    ) -> (u64, [u8; 16]) {
        let seq = self.echo_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = blake3::Hasher::new_keyed(&self.echo_secret);
        hasher.update(b"daemon-mesh/witness-echo-nonce/v1");
        hasher.update(&seq.to_le_bytes());
        hasher.update(&challenge.nonce);
        hasher.update(binding.as_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&digest.as_bytes()[..16]);
        (seq, nonce)
    }

    async fn send_echo_challenge(
        send: &mut iroh::endpoint::SendStream,
        echo: &WitnessEchoChallenge,
    ) -> Result<(), WitnessError> {
        let payload = to_dag_cbor(echo)?;
        let _ = write_raw_tagged_frame(send, TAG_WITNESS_ECHO_CHALLENGE, &payload).await?;
        Ok(())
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
        if self.ctx.pq_policy.require_pq_kem && !is_pq_kem_negotiated(&conn) {
            warn!(
                remote = %remote_id.fmt_short(),
                "witness pq-kem-required: rejecting QUIC connection without X25519MLKEM768"
            );
            conn.close(CHANNEL_BINDING_CLOSE_CODE.into(), b"pq-kem-required");
            return Ok(());
        }
        let session_binding = SessionBinding::Ed25519EndpointId(*remote_id.as_bytes());

        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => break,
            };
            let mut session = WitnessSessionMachine::new(self.max_bound_rtt_ns);

            let (tag, payload, _len) = match read_raw_tagged_frame(&mut recv).await {
                Ok(v) => v,
                Err(err) => {
                    let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                    debug_assert_eq!(session.receipt_count(), 0);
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
                    continue;
                }
            };

            if tag != TAG_WITNESS_CHALLENGE {
                let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                debug_assert_eq!(session.receipt_count(), 0);
                let _ = Self::send_response(
                    &mut send,
                    &WitnessResponse::Rejected {
                        code: 400,
                        reason: format!("unexpected-witness-tag-0x{tag:02x}"),
                    },
                )
                .await;
                let _ = send.finish();
                continue;
            }

            let challenge: WitnessChallenge = match from_dag_cbor(&payload) {
                Ok(c) => c,
                Err(err) => {
                    let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                    debug_assert_eq!(session.receipt_count(), 0);
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::Rejected {
                            code: 400,
                            reason: format!("challenge-cbor-decode-error: {err}"),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
            };

            // 1. Strict cryptographic channel binding via abstract SessionBindingVerifier.
            let channel_binding_ok = self.ctx.registry.read().ok().is_some_and(|reg| {
                self.ctx.session_binding_verifier.verify_binding(
                    challenge.subject,
                    &session_binding,
                    &reg,
                )
            });

            // 2. Verify epoch hash binding, non-self witnessing, and non-revoked/non-equivocating status.
            let rejection = if challenge.epoch_hash != Hash::from(challenge.epoch_cid) {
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

            match session.step(WitnessSessionEvent::RecvChallenge {
                channel_binding_ok,
                subject_valid: rejection.is_none(),
            }) {
                WitnessSessionState::Terminated(WitnessOutcome::RejectedChannelBinding) => {
                    debug_assert_eq!(session.receipt_count(), 0);
                    warn!(
                        subject = challenge.subject,
                        remote = %remote_id.fmt_short(),
                        "witness channel-binding-mismatch: caller failed SessionBindingVerifier check"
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
                    break;
                }
                WitnessSessionState::Terminated(WitnessOutcome::RejectedPolicy) => {
                    debug_assert_eq!(session.receipt_count(), 0);
                    let (code, reason) =
                        rejection.unwrap_or_else(|| (403, "witness-policy-rejected".to_owned()));
                    let _ =
                        Self::send_response(&mut send, &WitnessResponse::Rejected { code, reason })
                            .await;
                    let _ = send.finish();
                    continue;
                }
                WitnessSessionState::ChallengeVerified => {}
                _ => {
                    let _ = send.finish();
                    continue;
                }
            }

            // 3. Timed nonce-echo distance-bounding exchange on the same bi-stream:
            //    generate fresh `(echo_counter, echo_nonce)`, start monotonic timer `t0 = 0`,
            //    advance WitnessSessionMachine to `EchoIssued`, send WitnessEchoChallenge,
            //    read WitnessEchoResponse, and enforce `t1 - t0 <= max_bound_rtt_ns`.
            let (echo_counter, echo_nonce) = self.next_echo_nonce(&challenge, &session_binding);
            let echo_nonce_u64 = u64::from_le_bytes([
                echo_nonce[0],
                echo_nonce[1],
                echo_nonce[2],
                echo_nonce[3],
                echo_nonce[4],
                echo_nonce[5],
                echo_nonce[6],
                echo_nonce[7],
            ]);
            let echo_challenge = WitnessEchoChallenge { echo_nonce };
            let t0_instant = Instant::now();
            let issued_state = session.step(WitnessSessionEvent::IssueEcho {
                echo_counter,
                echo_nonce: echo_nonce_u64,
                t0: 0,
            });
            debug_assert!(matches!(
                issued_state,
                WitnessSessionState::EchoIssued { .. }
            ));

            if let Err(err) = Self::send_echo_challenge(&mut send, &echo_challenge).await {
                debug!(error = %err, "failed to send WitnessEchoChallenge");
                continue;
            }

            // Allow modest slack over max_bound_rtt_ns on stream read so delayed peers receive a
            // deterministic BoundTimeout response rather than an abrupt stream stall.
            let read_wait = Duration::from_nanos(self.max_bound_rtt_ns)
                .saturating_add(Duration::from_millis(500));
            let echo_frame = match timeout(read_wait, read_raw_tagged_frame(&mut recv)).await {
                Ok(Ok(frame)) => frame,
                Ok(Err(err)) => {
                    let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                    debug_assert_eq!(session.receipt_count(), 0);
                    debug!(error = %err, "failed to read WitnessEchoResponse");
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::Rejected {
                            code: 400,
                            reason: format!("echo-read-error: {err}"),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
                Err(_) => {
                    let rtt_ns = u64::try_from(t0_instant.elapsed().as_nanos())
                        .unwrap_or(u64::MAX)
                        .max(self.max_bound_rtt_ns.saturating_add(1));
                    let term = session.step(WitnessSessionEvent::RecvEchoResponse {
                        resp_nonce: echo_nonce_u64,
                        t1: rtt_ns,
                    });
                    debug_assert_eq!(
                        term,
                        WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout)
                    );
                    debug_assert_eq!(session.receipt_count(), 0);
                    warn!(
                        subject = challenge.subject,
                        rtt_ns,
                        max_bound_rtt_ns = self.max_bound_rtt_ns,
                        "distance-bounding echo read timed out"
                    );
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::BoundTimeout {
                            rtt_ns,
                            max_bound_rtt_ns: self.max_bound_rtt_ns,
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
            };

            let rtt_ns = u64::try_from(t0_instant.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let (echo_tag, echo_payload, _) = echo_frame;
            if echo_tag != TAG_WITNESS_ECHO_RESPONSE {
                let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                debug_assert_eq!(session.receipt_count(), 0);
                let _ = Self::send_response(
                    &mut send,
                    &WitnessResponse::Rejected {
                        code: 400,
                        reason: format!("unexpected-echo-tag-0x{echo_tag:02x}"),
                    },
                )
                .await;
                let _ = send.finish();
                continue;
            }
            let echo_resp: WitnessEchoResponse = match from_dag_cbor(&echo_payload) {
                Ok(r) => r,
                Err(err) => {
                    let _ = session.step(WitnessSessionEvent::RecvUnexpected);
                    debug_assert_eq!(session.receipt_count(), 0);
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::Rejected {
                            code: 400,
                            reason: format!("echo-cbor-decode-error: {err}"),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
            };

            // Full 128-bit echo nonce check mapped into WitnessSessionMachine's deterministic check.
            let resp_nonce_u64 = if echo_resp.echo_nonce == echo_nonce {
                echo_nonce_u64
            } else {
                echo_nonce_u64 ^ 1
            };

            match session.step(WitnessSessionEvent::RecvEchoResponse {
                resp_nonce: resp_nonce_u64,
                t1: rtt_ns,
            }) {
                WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol) => {
                    debug_assert_eq!(session.receipt_count(), 0);
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::Rejected {
                            code: 403,
                            reason: "echo-nonce-mismatch".to_owned(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
                WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout) => {
                    debug_assert_eq!(session.receipt_count(), 0);
                    warn!(
                        subject = challenge.subject,
                        rtt_ns,
                        max_bound_rtt_ns = self.max_bound_rtt_ns,
                        "distance-bounding echo RTT exceeded limit"
                    );
                    let _ = Self::send_response(
                        &mut send,
                        &WitnessResponse::BoundTimeout {
                            rtt_ns,
                            max_bound_rtt_ns: self.max_bound_rtt_ns,
                        },
                    )
                    .await;
                    let _ = send.finish();
                    continue;
                }
                WitnessSessionState::Terminated(WitnessOutcome::Receipt) => {
                    debug_assert_eq!(session.receipt_count(), 1);
                }
                _ => {
                    let _ = send.finish();
                    continue;
                }
            }

            // 4. Measure physical distance via the isolated `RangingSensor` HAL seam.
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
                    continue;
                }
            };

            // 5. Sign at most one `SignedWitnessReceipt` using this witness node's OWN private Ed25519 key.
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
        }

        Ok(())
    }
}

/// Query a single live witness `DaemonNode` over `DAEMON_WITNESS_ALPN`, completing the 2-step
/// timed nonce-echo distance-bounding handshake and returning the decoded `WitnessResponse`
/// and any QUIC application close error (such as `403` channel binding).
pub async fn request_witness_over_quic(
    endpoint: &Endpoint,
    target: EndpointAddr,
    challenge: WitnessChallenge,
    per_peer_timeout: Duration,
) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
    request_witness_over_quic_with_echo_delay(
        endpoint,
        target,
        challenge,
        per_peer_timeout,
        Duration::ZERO,
    )
    .await
}

/// Same as [`request_witness_over_quic`] with an optional caller-controlled delay before
/// returning `WitnessEchoResponse` (used to verify distance-bounding timeout enforcement).
pub async fn request_witness_over_quic_with_echo_delay(
    endpoint: &Endpoint,
    target: EndpointAddr,
    challenge: WitnessChallenge,
    per_peer_timeout: Duration,
    echo_delay: Duration,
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

        // Step 1: send WitnessChallenge (keep send stream open for Step 2b echo response).
        let _ = write_raw_tagged_frame(&mut send, TAG_WITNESS_CHALLENGE, &payload).await?;

        // Step 2: receive either WitnessEchoChallenge (normal path) or early WitnessResponse
        // (e.g. 403 channel-binding-mismatch rejection before echo).
        let (first_tag, first_payload, _len) = read_raw_tagged_frame(&mut recv).await?;
        let resp: WitnessResponse = if first_tag == TAG_WITNESS_ECHO_CHALLENGE {
            let echo_challenge: WitnessEchoChallenge = from_dag_cbor(&first_payload)?;
            if !echo_delay.is_zero() {
                tokio::time::sleep(echo_delay).await;
            }
            let echo_resp = WitnessEchoResponse {
                echo_nonce: echo_challenge.echo_nonce,
            };
            let echo_resp_payload = to_dag_cbor(&echo_resp)?;
            let _ =
                write_raw_tagged_frame(&mut send, TAG_WITNESS_ECHO_RESPONSE, &echo_resp_payload)
                    .await?;
            let _ = send.finish();

            let (final_tag, final_payload, _) = read_raw_tagged_frame(&mut recv).await?;
            if final_tag != TAG_WITNESS_RESPONSE {
                conn.close(0u32.into(), b"unexpected-tag");
                return Err(WitnessError::InvalidResponse(format!(
                    "expected witness response tag 0x{TAG_WITNESS_RESPONSE:02x}, got 0x{final_tag:02x}"
                )));
            }
            from_dag_cbor(&final_payload)?
        } else if first_tag == TAG_WITNESS_RESPONSE {
            let _ = send.finish();
            from_dag_cbor(&first_payload)?
        } else {
            let _ = send.finish();
            conn.close(0u32.into(), b"unexpected-tag");
            return Err(WitnessError::InvalidResponse(format!(
                "expected witness echo (0x{TAG_WITNESS_ECHO_CHALLENGE:02x}) or response (0x{TAG_WITNESS_RESPONSE:02x}), got 0x{first_tag:02x}"
            )));
        };

        if let WitnessResponse::BoundTimeout {
            rtt_ns,
            max_bound_rtt_ns,
        } = resp
        {
            conn.close(0u32.into(), b"bound-timeout");
            return Err(WitnessError::BoundTimeout {
                rtt_ns,
                max_bound_rtt_ns,
            });
        }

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

/// Query a single live witness `DaemonNode` over a pooled `DAEMON_WITNESS_ALPN` QUIC connection,
/// completing the 2-step timed nonce-echo distance-bounding exchange without closing the pooled
/// connection on normal success (evicting only on error, timeout, or channel-binding close).
pub async fn request_witness_pooled(
    endpoint: &Endpoint,
    pool: &crate::pool::QuicConnectionPool,
    target: EndpointAddr,
    challenge: WitnessChallenge,
    rpc_timeout: Duration,
) -> Result<(WitnessResponse, Option<ConnectionError>), WitnessError> {
    let peer_id = target.id;
    let payload = to_dag_cbor(&challenge)?;

    let outcome = timeout(rpc_timeout, async {
        let (conn, mut send, mut recv) = pool
            .open_bi(endpoint, target, DAEMON_WITNESS_ALPN)
            .await
            .map_err(WitnessError::Transport)?;

        // Step 1: send WitnessChallenge (keep send stream open for Step 2b echo response).
        let _ = write_raw_tagged_frame(&mut send, TAG_WITNESS_CHALLENGE, &payload).await?;

        // Step 2: receive either WitnessEchoChallenge (normal path) or early WitnessResponse
        // (e.g. 403 channel-binding-mismatch rejection before echo).
        let (first_tag, first_payload, _len) = read_raw_tagged_frame(&mut recv).await?;
        let resp: WitnessResponse = if first_tag == TAG_WITNESS_ECHO_CHALLENGE {
            let echo_challenge: WitnessEchoChallenge = from_dag_cbor(&first_payload)?;
            let echo_resp = WitnessEchoResponse {
                echo_nonce: echo_challenge.echo_nonce,
            };
            let echo_resp_payload = to_dag_cbor(&echo_resp)?;
            let _ =
                write_raw_tagged_frame(&mut send, TAG_WITNESS_ECHO_RESPONSE, &echo_resp_payload)
                    .await?;
            let _ = send.finish();

            let (final_tag, final_payload, _) = read_raw_tagged_frame(&mut recv).await?;
            if final_tag != TAG_WITNESS_RESPONSE {
                conn.close(0u32.into(), b"unexpected-tag");
                return Err(WitnessError::InvalidResponse(format!(
                    "expected witness response tag 0x{TAG_WITNESS_RESPONSE:02x}, got 0x{final_tag:02x}"
                )));
            }
            from_dag_cbor(&final_payload)?
        } else if first_tag == TAG_WITNESS_RESPONSE {
            let _ = send.finish();
            from_dag_cbor(&first_payload)?
        } else {
            let _ = send.finish();
            conn.close(0u32.into(), b"unexpected-tag");
            return Err(WitnessError::InvalidResponse(format!(
                "expected witness echo (0x{TAG_WITNESS_ECHO_CHALLENGE:02x}) or response (0x{TAG_WITNESS_RESPONSE:02x}), got 0x{first_tag:02x}"
            )));
        };

        if let WitnessResponse::BoundTimeout {
            rtt_ns,
            max_bound_rtt_ns,
        } = resp
        {
            return Err(WitnessError::BoundTimeout {
                rtt_ns,
                max_bound_rtt_ns,
            });
        }

        let close_err = match &resp {
            WitnessResponse::Rejected { code, reason }
                if *code == CHANNEL_BINDING_CLOSE_CODE && reason == "channel-binding-mismatch" =>
            {
                pool.evict(peer_id, DAEMON_WITNESS_ALPN);
                timeout(Duration::from_millis(500), conn.closed())
                    .await
                    .ok()
            }
            _ => None,
        };

        Ok::<_, WitnessError>((resp, close_err))
    })
    .await;

    match outcome {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => {
            pool.evict(peer_id, DAEMON_WITNESS_ALPN);
            Err(err)
        }
        Err(_) => {
            pool.evict(peer_id, DAEMON_WITNESS_ALPN);
            Err(WitnessError::Transport(
                "witness QUIC request timed out".to_owned(),
            ))
        }
    }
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
    echo_delay: Duration,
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
            .field("echo_delay", &self.echo_delay)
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
            echo_delay: Duration::ZERO,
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

    /// Configure an artificial echo-response delay (for testing distance-bounding RTT limits).
    #[must_use]
    pub const fn with_echo_delay(mut self, echo_delay: Duration) -> Self {
        self.echo_delay = echo_delay;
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
            let echo_delay = self.echo_delay;

            tasks.spawn(async move {
                let (resp, _close) = request_witness_over_quic_with_echo_delay(
                    &endpoint,
                    peer_addr,
                    challenge,
                    per_peer_timeout,
                    echo_delay,
                )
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
                    WitnessResponse::BoundTimeout {
                        rtt_ns,
                        max_bound_rtt_ns,
                    } => Err(WitnessError::BoundTimeout {
                        rtt_ns,
                        max_bound_rtt_ns,
                    }),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_bound_rtt_check_enforces_upper_limit() {
        assert!(enforce_distance_bound(1_000, 1_000).is_ok());
        assert!(enforce_distance_bound(500, 1_000).is_ok());
        let err = enforce_distance_bound(1_001, 1_000).expect_err("must reject excess RTT");
        assert!(matches!(
            err,
            WitnessError::BoundTimeout {
                rtt_ns: 1_001,
                max_bound_rtt_ns: 1_000
            }
        ));
    }

    #[test]
    fn witness_echo_frames_roundtrip_cbor() {
        let ch = WitnessEchoChallenge {
            echo_nonce: [0x5A; 16],
        };
        let encoded = to_dag_cbor(&ch).expect("encode echo challenge");
        let decoded: WitnessEchoChallenge = from_dag_cbor(&encoded).expect("decode echo challenge");
        assert_eq!(ch, decoded);

        let resp = WitnessEchoResponse {
            echo_nonce: [0xA5; 16],
        };
        let r_enc = to_dag_cbor(&resp).expect("encode echo response");
        let r_dec: WitnessEchoResponse = from_dag_cbor(&r_enc).expect("decode echo response");
        assert_eq!(resp, r_dec);
    }

    struct SequenceRangingSensor {
        queues: Mutex<BTreeMap<EndpointId, std::collections::VecDeque<u32>>>,
    }

    impl SequenceRangingSensor {
        fn new(entries: Vec<(EndpointId, Vec<u32>)>) -> Self {
            let mut map = BTreeMap::new();
            for (peer, seq) in entries {
                map.insert(peer, std::collections::VecDeque::from(seq));
            }
            Self {
                queues: Mutex::new(map),
            }
        }
    }

    impl RangingSensor for SequenceRangingSensor {
        fn measure_distance_cm(&self, peer: EndpointId) -> Result<u32, WitnessError> {
            let mut guard = self.queues.lock().expect("lock queues");
            let q = guard
                .get_mut(&peer)
                .ok_or_else(|| WitnessError::Unavailable("peer not configured".to_owned()))?;
            q.pop_front()
                .ok_or_else(|| WitnessError::Unavailable("sequence exhausted".to_owned()))
        }
    }

    fn test_endpoint_id(seed_byte: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed_byte; 32]).public()
    }

    #[test]
    fn morse_ranging_rejects_isolated_nlos_spikes_in_hold_prior_mode() {
        let peer = test_endpoint_id(0x11);
        // Baseline 120 cm -> +80 cm NLOS spike (200) -> 122 -> +260 cm NLOS spike (382) -> 118
        // -> negative multipath glitch (20) -> 121.
        let raw = SequenceRangingSensor::new(vec![(peer, vec![120, 200, 122, 382, 118, 20, 121])]);
        let sensor = MorseFilteredRangingSensor::with_default_config(raw);

        // Initial sample establishes baseline.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s0"), 120);
        assert_eq!(
            sensor.peer_state(&peer).expect("state").regime,
            MorseRangeRegime::Nominal
        );

        // +80 cm spike exceeds default 60 cm threshold at 100 ms -> held at prior 120 cm.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s1 spike"), 120);
        let st1 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st1.regime, MorseRangeRegime::PendingImpulse);
        assert_eq!(st1.pending_cm, Some(200));

        // Returns to 122 -> I_Morse = (200 - 120)*(200 - 122) = 80 * 78 = +6240 > 0 -> GlintRejected.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s2 recover"), 122);
        let st2 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st2.regime, MorseRangeRegime::GlintRejected);
        assert_eq!(st2.last_i_morse, 6_240);
        assert_eq!(st2.total_glints_rejected, 1);

        // +260 cm spike (382) -> held at prior 122 cm.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s3 spike"), 122);
        assert_eq!(
            sensor.peer_state(&peer).expect("state").regime,
            MorseRangeRegime::PendingImpulse
        );

        // Returns to 118 -> GlintRejected.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s4 recover"), 118);
        let st4 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st4.regime, MorseRangeRegime::GlintRejected);
        assert!(st4.last_i_morse > 0);
        assert_eq!(st4.total_glints_rejected, 2);

        // Negative 1-shot drop to 20 -> held at 118, then rejected on recovery to 121.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s5 neg spike"), 118);
        assert_eq!(sensor.measure_distance_cm(peer).expect("s6 recover"), 121);
        let st6 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st6.regime, MorseRangeRegime::GlintRejected);
        assert!(st6.last_i_morse > 0);
        assert_eq!(st6.total_glints_rejected, 3);
    }

    #[test]
    fn morse_ranging_passes_sustained_departure_and_approach_step_maneuvers() {
        let peer = test_endpoint_id(0x22);
        // Sustained departure: 100 -> 240 -> 255; then sustained approach: 255 -> 110 -> 110.
        let raw = SequenceRangingSensor::new(vec![(peer, vec![100, 240, 255, 110, 110])]);
        let sensor = MorseFilteredRangingSensor::with_default_config(raw);

        assert_eq!(sensor.measure_distance_cm(peer).expect("s0"), 100);
        // First sample of departure step deferred (holds 100).
        assert_eq!(sensor.measure_distance_cm(peer).expect("s1"), 100);
        // Monotone continuation (255) confirms StepManeuver with I_Morse = 140 * (-15) < 0.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s2"), 255);
        let st2 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st2.regime, MorseRangeRegime::StepManeuver);
        assert!(st2.last_i_morse < 0);
        assert_eq!(st2.total_step_maneuvers, 1);

        // Sustained approach step (255 -> 110 -> 110): deferred then confirmed plateau (I_Morse == 0).
        assert_eq!(sensor.measure_distance_cm(peer).expect("s3"), 255);
        assert_eq!(sensor.measure_distance_cm(peer).expect("s4"), 110);
        let st4 = sensor.peer_state(&peer).expect("state");
        assert_eq!(st4.regime, MorseRangeRegime::StepManeuver);
        assert_eq!(st4.last_i_morse, 0);
        assert_eq!(st4.total_step_maneuvers, 2);
    }

    #[test]
    fn morse_ranging_strict_confirmation_mode_returns_unavailable_on_pending_impulse() {
        let peer = test_endpoint_id(0x33);
        let raw = SequenceRangingSensor::new(vec![(peer, vec![150, 350, 152, 310, 315])]);
        let cfg = IntegerMorseRangeConfig {
            strict_confirmation: true,
            ..IntegerMorseRangeConfig::default()
        };
        let sensor = MorseFilteredRangingSensor::new(raw, cfg);

        assert_eq!(sensor.measure_distance_cm(peer).expect("s0"), 150);

        // Isolated +200 cm spike fails closed with exact unavailable error string.
        let err = sensor
            .measure_distance_cm(peer)
            .expect_err("strict mode must fail closed on PendingImpulse");
        match err {
            WitnessError::Unavailable(msg) => {
                assert_eq!(msg, "morse-pending-impulse-confirmation");
            }
            other => panic!("expected WitnessError::Unavailable, got {other:?}"),
        }
        // Recovery sample clears pending state and rejects spike.
        assert_eq!(sensor.measure_distance_cm(peer).expect("s2"), 152);
        assert_eq!(
            sensor.peer_state(&peer).expect("state").regime,
            MorseRangeRegime::GlintRejected
        );

        // Sustained step fails closed on sample 1, then confirms on sample 2.
        assert!(matches!(
            sensor.measure_distance_cm(peer),
            Err(WitnessError::Unavailable(ref m)) if m == "morse-pending-impulse-confirmation"
        ));
        assert_eq!(sensor.measure_distance_cm(peer).expect("s4"), 315);
        assert_eq!(
            sensor.peer_state(&peer).expect("state").regime,
            MorseRangeRegime::StepManeuver
        );
    }

    #[test]
    fn morse_ranging_isolates_multiple_endpoints_and_scales_dt_without_overflow() {
        let peer_a = test_endpoint_id(0x44);
        let peer_b = test_endpoint_id(0x55);

        let raw = SequenceRangingSensor::new(vec![
            (peer_a, vec![100, 320, 102]),
            (peer_b, vec![500, 520, 540]),
        ]);
        let sensor = MorseFilteredRangingSensor::with_default_config(raw);

        assert_eq!(sensor.measure_distance_cm(peer_a).expect("a0"), 100);
        assert_eq!(sensor.measure_distance_cm(peer_b).expect("b0"), 500);

        // Peer A enters PendingImpulse on +220 cm spike; Peer B continues Nominal unaffected.
        assert_eq!(sensor.measure_distance_cm(peer_a).expect("a1"), 100);
        assert_eq!(
            sensor.peer_state(&peer_a).expect("a state").regime,
            MorseRangeRegime::PendingImpulse
        );
        assert_eq!(sensor.measure_distance_cm(peer_b).expect("b1"), 520);
        assert_eq!(
            sensor.peer_state(&peer_b).expect("b state").regime,
            MorseRangeRegime::Nominal
        );

        // Peer A resolves GlintRejected while Peer B remains Nominal with 0 glints.
        assert_eq!(sensor.measure_distance_cm(peer_a).expect("a2"), 102);
        assert_eq!(sensor.measure_distance_cm(peer_b).expect("b2"), 540);
        assert_eq!(
            sensor
                .peer_state(&peer_a)
                .expect("a state")
                .total_glints_rejected,
            1
        );
        assert_eq!(
            sensor
                .peer_state(&peer_b)
                .expect("b state")
                .total_glints_rejected,
            0
        );

        // Verify integer dt_ms scaling and max_dt_ms clamping + u32::MAX overflow safety.
        let cfg = IntegerMorseRangeConfig::default();
        assert_eq!(cfg.scaled_threshold_cm(100), 60);
        assert_eq!(cfg.scaled_threshold_cm(500), 140);
        assert_eq!(cfg.scaled_threshold_cm(u64::MAX), 140);
        assert!(discrete_morse_range_product_i128(0, u32::MAX, 0) > 0);
        assert!(discrete_morse_range_product_i128(u32::MAX, 0, u32::MAX) > 0);
        assert_eq!(discrete_morse_range_product_i128(0, 100, 200), -10_000);
    }

    #[test]
    fn morse_ranging_blocks_bipolar_glitch_and_escalating_jump() {
        // Repro [500, 700, 50] in hold-prior mode: neither 700 nor 50 may leak on first sight.
        let peer_hold = test_endpoint_id(0x66);
        let raw_hold = SequenceRangingSensor::new(vec![(peer_hold, vec![500, 700, 50, 505])]);
        let sensor_hold = MorseFilteredRangingSensor::with_default_config(raw_hold);

        assert_eq!(sensor_hold.measure_distance_cm(peer_hold).expect("s0"), 500);
        // Upward spike 700 -> PendingImpulse holding 500.
        assert_eq!(sensor_hold.measure_distance_cm(peer_hold).expect("s1"), 500);
        assert_eq!(
            sensor_hold.peer_state(&peer_hold).expect("st").pending_cm,
            Some(700)
        );
        // Bipolar opposite glitch 50 (`return_diff = 450 > 60`) MUST re-arm PendingImpulse holding 500!
        assert_eq!(sensor_hold.measure_distance_cm(peer_hold).expect("s2"), 500);
        let st2 = sensor_hold.peer_state(&peer_hold).expect("st2");
        assert_eq!(st2.regime, MorseRangeRegime::PendingImpulse);
        assert_eq!(st2.validated_cm, 500);
        assert_eq!(st2.pending_cm, Some(50));
        // Return to 505 (`return_diff = 5 <= 60`) resolves GlintRejected cleanly.
        assert_eq!(sensor_hold.measure_distance_cm(peer_hold).expect("s3"), 505);
        assert_eq!(
            sensor_hold.peer_state(&peer_hold).expect("st3").regime,
            MorseRangeRegime::GlintRejected
        );

        // Same repro [500, 700, 50, 52] in strict confirmation mode: fails closed on both 700 and 50,
        // then confirms 52 only on sustained 2nd sample within threshold of 50.
        let peer_strict = test_endpoint_id(0x67);
        let raw_strict = SequenceRangingSensor::new(vec![(peer_strict, vec![500, 700, 50, 52])]);
        let sensor_strict = MorseFilteredRangingSensor::new(
            raw_strict,
            IntegerMorseRangeConfig {
                strict_confirmation: true,
                ..IntegerMorseRangeConfig::default()
            },
        );
        assert_eq!(
            sensor_strict.measure_distance_cm(peer_strict).expect("s0"),
            500
        );
        assert!(matches!(
            sensor_strict.measure_distance_cm(peer_strict),
            Err(WitnessError::Unavailable(ref m)) if m == "morse-pending-impulse-confirmation"
        ));
        assert!(matches!(
            sensor_strict.measure_distance_cm(peer_strict),
            Err(WitnessError::Unavailable(ref m)) if m == "morse-pending-impulse-confirmation"
        ));
        assert_eq!(
            sensor_strict.measure_distance_cm(peer_strict).expect("s3"),
            52
        );
        assert_eq!(
            sensor_strict.peer_state(&peer_strict).expect("st3").regime,
            MorseRangeRegime::StepManeuver
        );

        // Escalating same-direction jump [100, 240, 400, 410]: 400 (`step_diff = 160 > 60`) must re-arm.
        let peer_esc = test_endpoint_id(0x68);
        let raw_esc = SequenceRangingSensor::new(vec![(peer_esc, vec![100, 240, 400, 410])]);
        let sensor_esc = MorseFilteredRangingSensor::with_default_config(raw_esc);
        assert_eq!(sensor_esc.measure_distance_cm(peer_esc).expect("e0"), 100);
        assert_eq!(sensor_esc.measure_distance_cm(peer_esc).expect("e1"), 100);
        assert_eq!(sensor_esc.measure_distance_cm(peer_esc).expect("e2"), 100);
        assert_eq!(
            sensor_esc.peer_state(&peer_esc).expect("e2 st").pending_cm,
            Some(400)
        );
        assert_eq!(sensor_esc.measure_distance_cm(peer_esc).expect("e3"), 410);
        assert_eq!(
            sensor_esc.peer_state(&peer_esc).expect("e3 st").regime,
            MorseRangeRegime::StepManeuver
        );
    }

    #[test]
    fn morse_ranging_enforces_bounded_lru_peer_eviction() {
        let p1 = test_endpoint_id(0x71);
        let p2 = test_endpoint_id(0x72);
        let p3 = test_endpoint_id(0x73);
        let p4 = test_endpoint_id(0x74);

        let raw = SequenceRangingSensor::new(vec![
            (p1, vec![100, 105, 110]),
            (p2, vec![200]),
            (p3, vec![300]),
            (p4, vec![400]),
        ]);
        let cfg = IntegerMorseRangeConfig {
            max_tracked_peers: 2,
            ..IntegerMorseRangeConfig::default()
        };
        let sensor = MorseFilteredRangingSensor::new(raw, cfg);

        assert_eq!(sensor.measure_distance_cm(p1).expect("p1"), 100);
        assert_eq!(sensor.measure_distance_cm(p2).expect("p2"), 200);
        assert_eq!(sensor.tracked_peer_count(), 2);

        // Touch p1 so p2 becomes least-recently-used.
        assert_eq!(sensor.measure_distance_cm(p1).expect("p1 touch"), 105);
        // Inserting p3 MUST evict p2 (LRU) while retaining p1 and p3, staying strictly <= 2.
        assert_eq!(sensor.measure_distance_cm(p3).expect("p3"), 300);
        assert_eq!(sensor.tracked_peer_count(), 2);
        assert!(sensor.peer_state(&p1).is_some());
        assert!(sensor.peer_state(&p2).is_none());
        assert!(sensor.peer_state(&p3).is_some());

        // Inserting p4 evicts p1 (now LRU), retaining p3 and p4.
        assert_eq!(sensor.measure_distance_cm(p4).expect("p4"), 400);
        assert_eq!(sensor.tracked_peer_count(), 2);
        assert!(sensor.peer_state(&p1).is_none());
        assert!(sensor.peer_state(&p3).is_some());
        assert!(sensor.peer_state(&p4).is_some());

        // Even max_tracked_peers == 0 clamps safely to 1 without panic.
        let raw_cap0 = SequenceRangingSensor::new(vec![(p1, vec![10]), (p2, vec![20])]);
        let sensor_cap0 = MorseFilteredRangingSensor::new(
            raw_cap0,
            IntegerMorseRangeConfig {
                max_tracked_peers: 0,
                ..IntegerMorseRangeConfig::default()
            },
        );
        assert_eq!(sensor_cap0.measure_distance_cm(p1).expect("cap0 p1"), 10);
        assert_eq!(sensor_cap0.measure_distance_cm(p2).expect("cap0 p2"), 20);
        assert_eq!(sensor_cap0.tracked_peer_count(), 1);
        assert!(sensor_cap0.peer_state(&p1).is_none());
        assert!(sensor_cap0.peer_state(&p2).is_some());
    }
}
