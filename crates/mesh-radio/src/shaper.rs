//! Chiral airtime shaper and `HelicalTorusTopology` route selection for low-MTU packet radio.
//!
//! Separates urgent `256 B` `RatchetStrict` `I5` revocation/fault anti-entropy
//! ([`RadioPayloadKind::Gossip256`]) from bulk `640 B` auth/receipt cells and `OracleReport`s
//! using the canonical `#![forbid(unsafe_code)]`, zero-float [`ChiralDyadicCell64`] and
//! [`HelicalPhaseT2`] primitives from [`mesh_iroh::chiral_dyadic`]:
//! - **Homochiral toroidal lane (`u_plus`):** `Gossip256` packets are ALWAYS dispatched
//!   immediately over long-range toroidal chords (`±q mod N`), regardless of heterochiral queue
//!   depth or Besov `B^0_{infty, 1}` duty-cycle saturation (strict `I5` non-starvation).
//! - **Heterochiral poloidal lane (`u_minus`):** `AuthCell640`, `AuthReceipt640`, and
//!   `OracleReport` packets are routed over local poloidal ring neighbors (`±1 mod N`) when
//!   `besov_peak_norm(0) <= duty_cycle_besov_collar`, and deterministically paced while the
//!   Besov duty-cycle collar is saturated until [`ChiralAirtimeShaper::tick_airtime`] damps the
//!   airtime pressure back within budget.

use std::collections::VecDeque;

use mesh_iroh::chiral_dyadic::{ChiralDyadicCell64, HelicalPhaseT2, HelicalTorusTopology, Q16_ONE};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::frame::{MAX_RADIO_FRAGMENTS, RadioMtuProfile, RadioPayloadKind};

/// Fixed-point Q16.16 airtime impulse injected per on-air radio fragment (`1.0 == 65536`).
pub const AIRTIME_FRAGMENT_IMPULSE_Q16: i32 = Q16_ONE as i32;

/// Default base viscous damping rate in Q12 (`32 / 4096`) applied per `tick_airtime()`.
pub const DEFAULT_NU_BASE_Q12: u16 = 32;

/// Default Besov `B^0_{infty, 1}` surge-viscosity threshold (`5.0` fragment-equivalents in Q16.16).
pub const DEFAULT_BESOV_CAP: u64 = 5 * (Q16_ONE as u64);

/// Default Besov `B^0_{infty, 1}` duty-cycle collar (`6.0` fragment-equivalents in Q16.16,
/// corresponding to two `640 B` cells on `MeshtasticLoRa237`).
pub const DEFAULT_DUTY_CYCLE_BESOV_COLLAR: u64 = 6 * (Q16_ONE as u64);

/// Default upper bound on queued homochiral (`Gossip256`) items.
pub const DEFAULT_MAX_HOMOCHIRAL_QUEUE: usize = 64;

/// Default upper bound on queued heterochiral bulk items.
pub const DEFAULT_MAX_HETEROCHIRAL_QUEUE: usize = 128;

/// Coprime toroidal winding step applied to [`HelicalPhaseT2`] per `tick_airtime()`.
pub const DEFAULT_WINDING_P_TOR: u16 = 257;

/// Coprime poloidal winding step applied to [`HelicalPhaseT2`] per `tick_airtime()`.
pub const DEFAULT_WINDING_Q_POL: u16 = 613;

/// Chiral traffic lane separating urgent `256 B` `I5` revocation gossip from bulk radio traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChiralTrafficLane {
    /// Urgent `256 B` `RatchetStrict` `I5` revocations/faults ([`RadioPayloadKind::Gossip256`]).
    /// Mapped to homochiral shells (`u_plus`) and toroidal chords (`±q mod N`).
    HomochiralToroidal,
    /// Bulk `640 B` auth/receipt cells and DAG-CBOR `OracleReport` payloads.
    /// Mapped to heterochiral shells (`u_minus`) and poloidal local neighbors (`±1 mod N`).
    HeterochiralPoloidal,
}

impl ChiralTrafficLane {
    /// Canonical helical-torus routing class associated with this chiral lane.
    #[inline]
    #[must_use]
    pub const fn routing_class(self) -> ShaperRoutingClass {
        match self {
            Self::HomochiralToroidal => ShaperRoutingClass::ToroidalChord,
            Self::HeterochiralPoloidal => ShaperRoutingClass::PoloidalLocal,
        }
    }
}

/// Helical-torus `C_N(1, q)` link class selected for radio dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ShaperRoutingClass {
    /// Long-range toroidal chord neighbors (`±q mod N`) for urgent `I5` revocation dissemination.
    ToroidalChord,
    /// Local poloidal ring neighbors (`±1 mod N`) for bulk auth/receipt/oracle traffic.
    PoloidalLocal,
}

/// Zero-allocation scheduling decision emitted by [`ChiralAirtimeCore::poll_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShaperDispatchDecision {
    /// A queued packet was selected for immediate transmission on `routing`.
    Dispatch {
        lane: ChiralTrafficLane,
        routing: ShaperRoutingClass,
        besov_airtime_norm: u64,
    },
    /// Heterochiral bulk traffic was deferred because `besov_airtime_norm` exceeded
    /// `duty_cycle_besov_collar` (while zero homochiral `Gossip256` packets were queued).
    Paced {
        besov_airtime_norm: u64,
        pending_bulk: usize,
    },
    /// Both chiral queues are empty.
    Idle { besov_airtime_norm: u64 },
}

impl ShaperDispatchDecision {
    /// Besov `B^0_{infty, 1}` airtime norm observed when this decision was produced.
    #[inline]
    #[must_use]
    pub const fn besov_airtime_norm(self) -> u64 {
        match self {
            Self::Dispatch {
                besov_airtime_norm, ..
            }
            | Self::Paced {
                besov_airtime_norm, ..
            }
            | Self::Idle { besov_airtime_norm } => besov_airtime_norm,
        }
    }

    /// Returns `true` if heterochiral bulk traffic was paced by the Besov duty-cycle collar.
    #[inline]
    #[must_use]
    pub const fn is_paced(self) -> bool {
        matches!(self, Self::Paced { .. })
    }

    /// Selected chiral traffic lane when a packet was dispatched.
    #[inline]
    #[must_use]
    pub const fn lane(self) -> Option<ChiralTrafficLane> {
        match self {
            Self::Dispatch { lane, .. } => Some(lane),
            Self::Paced { .. } | Self::Idle { .. } => None,
        }
    }

    /// Selected helical-torus routing class when a packet was dispatched.
    #[inline]
    #[must_use]
    pub const fn routing(self) -> Option<ShaperRoutingClass> {
        match self {
            Self::Dispatch { routing, .. } => Some(routing),
            Self::Paced { .. } | Self::Idle { .. } => None,
        }
    }
}

/// Queue capacity error returned when a chiral traffic lane is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ShaperEnqueueError {
    #[error("homochiral toroidal queue is full (limit {limit})")]
    HomochiralQueueFull { limit: usize },
    #[error("heterochiral poloidal queue is full (limit {limit})")]
    HeterochiralQueueFull { limit: usize },
}

/// Configuration for [`ChiralAirtimeCore`] and [`ChiralAirtimeShaper`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChiralAirtimeShaperConfig {
    /// Base viscous damping rate in Q12 (`0..=4096`) applied on each `tick_airtime()`.
    pub nu_base_q12: u16,
    /// Besov `B^0_{infty, 1}` threshold above which quadratic surge viscosity activates.
    pub besov_cap: u64,
    /// Besov `B^0_{infty, 1}` duty-cycle collar above which heterochiral bulk is paced.
    /// Homochiral `Gossip256` (`I5` revocation) traffic is never paced by this collar.
    pub duty_cycle_besov_collar: u64,
    /// Hard upper bound on queued homochiral (`Gossip256`) items.
    pub max_homochiral_queue: usize,
    /// Hard upper bound on queued heterochiral bulk items.
    pub max_heterochiral_queue: usize,
}

impl Default for ChiralAirtimeShaperConfig {
    fn default() -> Self {
        Self {
            nu_base_q12: DEFAULT_NU_BASE_Q12,
            besov_cap: DEFAULT_BESOV_CAP,
            duty_cycle_besov_collar: DEFAULT_DUTY_CYCLE_BESOV_COLLAR,
            max_homochiral_queue: DEFAULT_MAX_HOMOCHIRAL_QUEUE,
            max_heterochiral_queue: DEFAULT_MAX_HETEROCHIRAL_QUEUE,
        }
    }
}

/// Telemetry snapshot of queue depths, dispatch totals, and Besov airtime state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShaperTelemetry {
    pub homochiral_pending: usize,
    pub heterochiral_pending: usize,
    pub homochiral_dispatched: u64,
    pub heterochiral_dispatched: u64,
    pub bulk_paced_events: u64,
    pub airtime_ticks: u64,
    pub besov_airtime_norm: u64,
    pub chirality_index_q16: i64,
}

/// Classify a [`RadioPayloadKind`] into its chiral traffic lane.
///
/// - [`RadioPayloadKind::Gossip256`] -> [`ChiralTrafficLane::HomochiralToroidal`]
/// - [`RadioPayloadKind::AuthCell640`], [`RadioPayloadKind::AuthReceipt640`],
///   [`RadioPayloadKind::OracleReport`] -> [`ChiralTrafficLane::HeterochiralPoloidal`]
#[inline]
#[must_use]
pub const fn classify_kind(kind: RadioPayloadKind) -> ChiralTrafficLane {
    match kind {
        RadioPayloadKind::Gossip256 => ChiralTrafficLane::HomochiralToroidal,
        RadioPayloadKind::AuthCell640
        | RadioPayloadKind::AuthReceipt640
        | RadioPayloadKind::OracleReport => ChiralTrafficLane::HeterochiralPoloidal,
    }
}

/// Estimate bounded on-air fragment count (`1..=MAX_RADIO_FRAGMENTS`) for `payload_bytes`
/// under `profile`, using pure integer arithmetic.
#[inline]
#[must_use]
pub const fn estimated_fragment_count(profile: RadioMtuProfile, payload_bytes: usize) -> usize {
    let max_chunk = profile.max_fragment_payload_bytes();
    let effective_bytes = if payload_bytes == 0 { 1 } else { payload_bytes };
    let raw = effective_bytes.div_ceil(max_chunk);
    if raw == 0 {
        1
    } else if raw > MAX_RADIO_FRAGMENTS {
        MAX_RADIO_FRAGMENTS
    } else {
        raw
    }
}

/// Select the 2 helical-torus next-hop peers for `self_id` according to `lane`:
/// - [`ChiralTrafficLane::HomochiralToroidal`] routes over toroidal chords (`±q mod N`).
/// - [`ChiralTrafficLane::HeterochiralPoloidal`] routes over local poloidal neighbors (`±1 mod N`).
#[inline]
#[must_use]
pub fn select_route_peers<Id: Ord + Copy>(
    topo: &HelicalTorusTopology<Id>,
    self_id: Id,
    lane: ChiralTrafficLane,
) -> Option<[Id; 2]> {
    match lane {
        ChiralTrafficLane::HomochiralToroidal => topo.toroidal_neighbors(self_id),
        ChiralTrafficLane::HeterochiralPoloidal => topo.poloidal_neighbors(self_id),
    }
}

/// Zero-allocation chiral airtime state machine backed by fixed counters,
/// [`ChiralDyadicCell64`], and [`HelicalPhaseT2`].
///
/// Designed for zero heap blowup under Kani CBMC bit-vector verification while driving the
/// exact scheduling semantics of [`ChiralAirtimeShaper`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChiralAirtimeCore {
    config: ChiralAirtimeShaperConfig,
    cell: ChiralDyadicCell64,
    phase: HelicalPhaseT2,
    homochiral_pending: usize,
    heterochiral_pending: usize,
    homochiral_dispatched: u64,
    heterochiral_dispatched: u64,
    bulk_paced_events: u64,
    airtime_ticks: u64,
    last_decision: ShaperDispatchDecision,
}

impl Default for ChiralAirtimeCore {
    fn default() -> Self {
        Self::new(ChiralAirtimeShaperConfig::default())
    }
}

impl ChiralAirtimeCore {
    /// Construct a fresh [`ChiralAirtimeCore`] at zero Besov energy and origin `T^2` phase.
    #[inline]
    #[must_use]
    pub const fn new(config: ChiralAirtimeShaperConfig) -> Self {
        Self {
            config,
            cell: ChiralDyadicCell64::ZERO,
            phase: HelicalPhaseT2::ZERO,
            homochiral_pending: 0,
            heterochiral_pending: 0,
            homochiral_dispatched: 0,
            heterochiral_dispatched: 0,
            bulk_paced_events: 0,
            airtime_ticks: 0,
            last_decision: ShaperDispatchDecision::Idle {
                besov_airtime_norm: 0,
            },
        }
    }

    /// Construct a [`ChiralAirtimeCore`] from explicit configuration, dyadic cell, and phase.
    #[inline]
    #[must_use]
    pub fn from_parts(
        config: ChiralAirtimeShaperConfig,
        cell: ChiralDyadicCell64,
        phase: HelicalPhaseT2,
    ) -> Self {
        let norm = cell.besov_peak_norm(0);
        Self {
            config,
            cell,
            phase,
            homochiral_pending: 0,
            heterochiral_pending: 0,
            homochiral_dispatched: 0,
            heterochiral_dispatched: 0,
            bulk_paced_events: 0,
            airtime_ticks: 0,
            last_decision: ShaperDispatchDecision::Idle {
                besov_airtime_norm: norm,
            },
        }
    }

    /// Return the active [`ChiralAirtimeShaperConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> ChiralAirtimeShaperConfig {
        self.config
    }

    /// Return a reference to the underlying 64-byte-aligned [`ChiralDyadicCell64`].
    #[inline]
    #[must_use]
    pub const fn cell(&self) -> &ChiralDyadicCell64 {
        &self.cell
    }

    /// Return the current [`HelicalPhaseT2`] oscillator state.
    #[inline]
    #[must_use]
    pub const fn phase(&self) -> HelicalPhaseT2 {
        self.phase
    }

    /// Number of queued homochiral (`Gossip256`) packets.
    #[inline]
    #[must_use]
    pub const fn homochiral_pending(&self) -> usize {
        self.homochiral_pending
    }

    /// Number of queued heterochiral bulk packets.
    #[inline]
    #[must_use]
    pub const fn heterochiral_pending(&self) -> usize {
        self.heterochiral_pending
    }

    /// Current discrete Besov `B^0_{infty, 1}` airtime norm (`cell.besov_peak_norm(0)`).
    #[inline]
    #[must_use]
    pub fn besov_airtime_norm(&self) -> u64 {
        self.cell.besov_peak_norm(0)
    }

    /// Most recent scheduling decision produced by [`Self::poll_decision`].
    #[inline]
    #[must_use]
    pub const fn last_decision(&self) -> ShaperDispatchDecision {
        self.last_decision
    }

    /// Snapshot current queue, pacing, and Besov telemetry counters.
    #[inline]
    #[must_use]
    pub fn telemetry(&self) -> ShaperTelemetry {
        ShaperTelemetry {
            homochiral_pending: self.homochiral_pending,
            heterochiral_pending: self.heterochiral_pending,
            homochiral_dispatched: self.homochiral_dispatched,
            heterochiral_dispatched: self.heterochiral_dispatched,
            bulk_paced_events: self.bulk_paced_events,
            airtime_ticks: self.airtime_ticks,
            besov_airtime_norm: self.cell.besov_peak_norm(0),
            chirality_index_q16: self.cell.chirality_index_q16(),
        }
    }

    /// Record an enqueued radio payload, injecting fragment-scaled airtime load into `u_plus`
    /// (for `Gossip256`) or high-`k` `u_minus` shells (for bulk payloads).
    ///
    /// Returns `(lane, estimated_fragments)` on success.
    pub fn record_enqueue(
        &mut self,
        profile: RadioMtuProfile,
        kind: RadioPayloadKind,
        payload_bytes: usize,
    ) -> Result<(ChiralTrafficLane, usize), ShaperEnqueueError> {
        let lane = classify_kind(kind);
        let frags = estimated_fragment_count(profile, payload_bytes);

        match lane {
            ChiralTrafficLane::HomochiralToroidal => {
                if self.homochiral_pending >= self.config.max_homochiral_queue {
                    return Err(ShaperEnqueueError::HomochiralQueueFull {
                        limit: self.config.max_homochiral_queue,
                    });
                }
                let impulse = (frags as i32).saturating_mul(AIRTIME_FRAGMENT_IMPULSE_Q16);
                let shell = if frags <= 1 { 0 } else { 1 };
                self.cell.inject_homochiral(shell, impulse);
                self.homochiral_pending = self.homochiral_pending.saturating_add(1);
            }
            ChiralTrafficLane::HeterochiralPoloidal => {
                if self.heterochiral_pending >= self.config.max_heterochiral_queue {
                    return Err(ShaperEnqueueError::HeterochiralQueueFull {
                        limit: self.config.max_heterochiral_queue,
                    });
                }
                let impulse = (frags as i32).saturating_mul(AIRTIME_FRAGMENT_IMPULSE_Q16);
                let offset = if frags >= 4 { 3 } else { frags - 1 };
                let shell = 4 + offset;
                self.cell.inject_heterochiral(shell, impulse);
                self.heterochiral_pending = self.heterochiral_pending.saturating_add(1);
            }
        }

        let p_lo = (payload_bytes & 0xFF) as u8;
        let p_hi = ((payload_bytes >> 8) & 0xFF) as u8;
        self.phase
            .perturb_from_bytes(&[kind as u8, frags as u8, p_lo, p_hi]);
        Ok((lane, frags))
    }

    /// Evaluate the next dispatch decision under `profile`.
    ///
    /// **Strict `I5` non-starvation invariant:** whenever `homochiral_pending > 0`, this method
    /// ALWAYS dispatches `HomochiralToroidal` over `ToroidalChord` (`±q mod N`), irrespective of
    /// heterochiral queue depth or Besov duty-cycle collar saturation.
    pub fn poll_decision(&mut self, _profile: RadioMtuProfile) -> ShaperDispatchDecision {
        let norm = self.cell.besov_peak_norm(0);

        if self.homochiral_pending > 0 {
            self.homochiral_pending -= 1;
            self.homochiral_dispatched = self.homochiral_dispatched.saturating_add(1);
            let decision = ShaperDispatchDecision::Dispatch {
                lane: ChiralTrafficLane::HomochiralToroidal,
                routing: ShaperRoutingClass::ToroidalChord,
                besov_airtime_norm: norm,
            };
            self.last_decision = decision;
            return decision;
        }

        if self.heterochiral_pending > 0 {
            if norm <= self.config.duty_cycle_besov_collar {
                self.heterochiral_pending -= 1;
                self.heterochiral_dispatched = self.heterochiral_dispatched.saturating_add(1);
                let decision = ShaperDispatchDecision::Dispatch {
                    lane: ChiralTrafficLane::HeterochiralPoloidal,
                    routing: ShaperRoutingClass::PoloidalLocal,
                    besov_airtime_norm: norm,
                };
                self.last_decision = decision;
                return decision;
            }
            self.bulk_paced_events = self.bulk_paced_events.saturating_add(1);
            let decision = ShaperDispatchDecision::Paced {
                besov_airtime_norm: norm,
                pending_bulk: self.heterochiral_pending,
            };
            self.last_decision = decision;
            return decision;
        }

        let decision = ShaperDispatchDecision::Idle {
            besov_airtime_norm: norm,
        };
        self.last_decision = decision;
        decision
    }

    /// Advance the helical `T^2` phase and step [`ChiralDyadicCell64`] viscous/surge damping
    /// by one airtime slot.
    pub fn tick_airtime(&mut self) {
        self.phase
            .step_winding(DEFAULT_WINDING_P_TOR, DEFAULT_WINDING_Q_POL);
        let pitch_q12 = self.phase.pitch_q12();
        self.cell
            .step(self.config.nu_base_q12, self.config.besov_cap, pitch_q12);
        self.airtime_ticks = self.airtime_ticks.saturating_add(1);
    }
}

#[derive(Debug, Clone)]
struct QueuedEntry<T> {
    kind: RadioPayloadKind,
    payload_bytes: usize,
    item: T,
}

/// Packet selected for transmission by [`ChiralAirtimeShaper`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapedPacket<T> {
    pub kind: RadioPayloadKind,
    pub lane: ChiralTrafficLane,
    pub routing: ShaperRoutingClass,
    pub payload_bytes: usize,
    pub fragment_count: usize,
    pub besov_airtime_norm: u64,
    pub item: T,
}

/// Full outcome returned by [`ChiralAirtimeShaper::poll_outcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShaperPollOutcome<T> {
    /// A packet was dequeued and cleared for transmission.
    Dispatched(ShapedPacket<T>),
    /// Heterochiral bulk traffic was deferred because the Besov duty-cycle collar is saturated.
    Paced {
        besov_airtime_norm: u64,
        pending_bulk: usize,
    },
    /// Both queues are empty.
    Idle { besov_airtime_norm: u64 },
}

/// Stateful `VecDeque`-backed chiral airtime shaper wrapping [`ChiralAirtimeCore`].
#[derive(Debug, Clone)]
pub struct ChiralAirtimeShaper<T> {
    profile: RadioMtuProfile,
    core: ChiralAirtimeCore,
    homochiral_queue: VecDeque<QueuedEntry<T>>,
    heterochiral_queue: VecDeque<QueuedEntry<T>>,
}

impl<T> ChiralAirtimeShaper<T> {
    /// Construct a [`ChiralAirtimeShaper`] for `profile` with explicit `config`.
    #[must_use]
    pub fn new(profile: RadioMtuProfile, config: ChiralAirtimeShaperConfig) -> Self {
        Self {
            profile,
            core: ChiralAirtimeCore::new(config),
            homochiral_queue: VecDeque::new(),
            heterochiral_queue: VecDeque::new(),
        }
    }

    /// Construct a [`ChiralAirtimeShaper`] for `profile` using [`ChiralAirtimeShaperConfig::default`].
    #[must_use]
    pub fn with_default_config(profile: RadioMtuProfile) -> Self {
        Self::new(profile, ChiralAirtimeShaperConfig::default())
    }

    /// Classify a [`RadioPayloadKind`] into its chiral traffic lane.
    #[inline]
    #[must_use]
    pub const fn classify_kind(kind: RadioPayloadKind) -> ChiralTrafficLane {
        classify_kind(kind)
    }

    /// Default [`RadioMtuProfile`] used by [`Self::enqueue`].
    #[inline]
    #[must_use]
    pub const fn profile(&self) -> RadioMtuProfile {
        self.profile
    }

    /// Reference to the underlying zero-allocation [`ChiralAirtimeCore`].
    #[inline]
    #[must_use]
    pub const fn core(&self) -> &ChiralAirtimeCore {
        &self.core
    }

    /// Active [`ChiralAirtimeShaperConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> ChiralAirtimeShaperConfig {
        self.core.config()
    }

    /// Reference to the underlying [`ChiralDyadicCell64`].
    #[inline]
    #[must_use]
    pub const fn cell(&self) -> &ChiralDyadicCell64 {
        self.core.cell()
    }

    /// Current [`HelicalPhaseT2`] state.
    #[inline]
    #[must_use]
    pub const fn phase(&self) -> HelicalPhaseT2 {
        self.core.phase()
    }

    /// Current Besov `B^0_{infty, 1}` airtime norm.
    #[inline]
    #[must_use]
    pub fn besov_airtime_norm(&self) -> u64 {
        self.core.besov_airtime_norm()
    }

    /// Most recent scheduling decision (`Dispatch`, `Paced`, or `Idle`).
    #[inline]
    #[must_use]
    pub const fn last_decision(&self) -> ShaperDispatchDecision {
        self.core.last_decision()
    }

    /// Current shaper telemetry snapshot.
    #[inline]
    #[must_use]
    pub fn telemetry(&self) -> ShaperTelemetry {
        self.core.telemetry()
    }

    /// Number of queued homochiral (`Gossip256`) items.
    #[inline]
    #[must_use]
    pub fn homochiral_len(&self) -> usize {
        self.homochiral_queue.len()
    }

    /// Number of queued heterochiral bulk items.
    #[inline]
    #[must_use]
    pub fn heterochiral_len(&self) -> usize {
        self.heterochiral_queue.len()
    }

    /// Returns `true` when both chiral queues are empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.homochiral_queue.is_empty() && self.heterochiral_queue.is_empty()
    }

    /// Enqueue `item` under `self.profile()`, routing `Gossip256` into the homochiral lane and
    /// bulk payloads into the heterochiral lane while injecting fragment-scaled airtime load.
    pub fn enqueue(
        &mut self,
        kind: RadioPayloadKind,
        payload_bytes: usize,
        item: T,
    ) -> Result<ChiralTrafficLane, ShaperEnqueueError> {
        self.enqueue_for_profile(self.profile, kind, payload_bytes, item)
    }

    /// Enqueue `item` using an explicit [`RadioMtuProfile`] for fragment-scaled airtime accounting.
    pub fn enqueue_for_profile(
        &mut self,
        profile: RadioMtuProfile,
        kind: RadioPayloadKind,
        payload_bytes: usize,
        item: T,
    ) -> Result<ChiralTrafficLane, ShaperEnqueueError> {
        let (lane, _frags) = self.core.record_enqueue(profile, kind, payload_bytes)?;
        let entry = QueuedEntry {
            kind,
            payload_bytes,
            item,
        };
        match lane {
            ChiralTrafficLane::HomochiralToroidal => self.homochiral_queue.push_back(entry),
            ChiralTrafficLane::HeterochiralPoloidal => self.heterochiral_queue.push_back(entry),
        }
        Ok(lane)
    }

    /// Poll the shaper under `profile`, returning [`ShaperPollOutcome::Dispatched`],
    /// [`ShaperPollOutcome::Paced`], or [`ShaperPollOutcome::Idle`].
    pub fn poll_outcome(&mut self, profile: RadioMtuProfile) -> ShaperPollOutcome<T> {
        match self.core.poll_decision(profile) {
            ShaperDispatchDecision::Dispatch {
                lane: ChiralTrafficLane::HomochiralToroidal,
                routing,
                besov_airtime_norm,
            } => {
                let entry = self
                    .homochiral_queue
                    .pop_front()
                    .expect("homochiral queue synchronized with ChiralAirtimeCore counter");
                let fragment_count = estimated_fragment_count(profile, entry.payload_bytes);
                ShaperPollOutcome::Dispatched(ShapedPacket {
                    kind: entry.kind,
                    lane: ChiralTrafficLane::HomochiralToroidal,
                    routing,
                    payload_bytes: entry.payload_bytes,
                    fragment_count,
                    besov_airtime_norm,
                    item: entry.item,
                })
            }
            ShaperDispatchDecision::Dispatch {
                lane: ChiralTrafficLane::HeterochiralPoloidal,
                routing,
                besov_airtime_norm,
            } => {
                let entry = self
                    .heterochiral_queue
                    .pop_front()
                    .expect("heterochiral queue synchronized with ChiralAirtimeCore counter");
                let fragment_count = estimated_fragment_count(profile, entry.payload_bytes);
                ShaperPollOutcome::Dispatched(ShapedPacket {
                    kind: entry.kind,
                    lane: ChiralTrafficLane::HeterochiralPoloidal,
                    routing,
                    payload_bytes: entry.payload_bytes,
                    fragment_count,
                    besov_airtime_norm,
                    item: entry.item,
                })
            }
            ShaperDispatchDecision::Paced {
                besov_airtime_norm,
                pending_bulk,
            } => ShaperPollOutcome::Paced {
                besov_airtime_norm,
                pending_bulk,
            },
            ShaperDispatchDecision::Idle { besov_airtime_norm } => {
                ShaperPollOutcome::Idle { besov_airtime_norm }
            }
        }
    }

    /// Poll the next ready [`ShapedPacket`] under `profile`.
    ///
    /// Returns `Some(packet)` immediately for any queued homochiral `Gossip256` packet or
    /// unpaced heterochiral bulk packet, and `None` when idle or when bulk is Besov-paced
    /// (inspect [`Self::last_decision`] or call [`Self::poll_outcome`] to distinguish `Paced`
    /// from `Idle`).
    pub fn poll_next(&mut self, profile: RadioMtuProfile) -> Option<ShapedPacket<T>> {
        match self.poll_outcome(profile) {
            ShaperPollOutcome::Dispatched(pkt) => Some(pkt),
            ShaperPollOutcome::Paced { .. } | ShaperPollOutcome::Idle { .. } => None,
        }
    }

    /// Advance `HelicalPhaseT2` and step `ChiralDyadicCell64` viscous/surge damping by one tick.
    pub fn tick_airtime(&mut self) {
        self.core.tick_airtime();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn classify_kind_separates_gossip256_from_bulk() {
        assert_eq!(
            classify_kind(RadioPayloadKind::Gossip256),
            ChiralTrafficLane::HomochiralToroidal
        );
        assert_eq!(
            classify_kind(RadioPayloadKind::AuthCell640),
            ChiralTrafficLane::HeterochiralPoloidal
        );
        assert_eq!(
            classify_kind(RadioPayloadKind::AuthReceipt640),
            ChiralTrafficLane::HeterochiralPoloidal
        );
        assert_eq!(
            classify_kind(RadioPayloadKind::OracleReport),
            ChiralTrafficLane::HeterochiralPoloidal
        );

        assert_eq!(
            ChiralTrafficLane::HomochiralToroidal.routing_class(),
            ShaperRoutingClass::ToroidalChord
        );
        assert_eq!(
            ChiralTrafficLane::HeterochiralPoloidal.routing_class(),
            ShaperRoutingClass::PoloidalLocal
        );
    }

    #[test]
    fn fragment_count_estimates_match_mtu_profiles() {
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::MeshtasticLoRa237, 256),
            2
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::MeshtasticLoRa237, 640),
            3
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::MeshtasticLoRa237, 1280),
            6
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::Reticulum500, 256),
            1
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::Reticulum500, 640),
            2
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::BleL2cap640, 256),
            1
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::BleL2cap640, 640),
            2
        );
        assert_eq!(
            estimated_fragment_count(RadioMtuProfile::MeshtasticLoRa237, 0),
            1
        );
    }

    #[test]
    fn i5_gossip_never_starves_under_640b_lora_saturation_and_bulk_recovers_after_ticks() {
        let profile = RadioMtuProfile::MeshtasticLoRa237;
        let mut shaper: ChiralAirtimeShaper<&'static str> =
            ChiralAirtimeShaper::with_default_config(profile);

        // Saturate with 4 x 640 B cells (4 * 3 = 12 frags -> 12 * 65536 = 786432 > 393216 collar).
        for label in ["bulk-1", "bulk-2", "bulk-3", "bulk-4"] {
            let lane = shaper
                .enqueue(RadioPayloadKind::AuthCell640, 640, label)
                .expect("enqueue bulk");
            assert_eq!(lane, ChiralTrafficLane::HeterochiralPoloidal);
        }
        assert!(shaper.besov_airtime_norm() > shaper.config().duty_cycle_besov_collar);

        // Polling bulk while saturated returns Paced (and poll_next returns None).
        assert!(matches!(
            shaper.poll_outcome(profile),
            ShaperPollOutcome::Paced {
                pending_bulk: 4,
                ..
            }
        ));
        assert!(shaper.last_decision().is_paced());
        assert!(shaper.poll_next(profile).is_none());
        assert_eq!(shaper.heterochiral_len(), 4);

        // Inject an urgent 256 B I5 revocation mid-saturation -> MUST dispatch immediately on ToroidalChord!
        let lane = shaper
            .enqueue(RadioPayloadKind::Gossip256, 256, "i5-revocation")
            .expect("enqueue gossip256");
        assert_eq!(lane, ChiralTrafficLane::HomochiralToroidal);

        let urgent = shaper
            .poll_next(profile)
            .expect("homochiral Gossip256 must never starve");
        assert_eq!(urgent.item, "i5-revocation");
        assert_eq!(urgent.kind, RadioPayloadKind::Gossip256);
        assert_eq!(urgent.lane, ChiralTrafficLane::HomochiralToroidal);
        assert_eq!(urgent.routing, ShaperRoutingClass::ToroidalChord);
        assert_eq!(urgent.fragment_count, 2);
        assert_eq!(shaper.homochiral_len(), 0);
        assert_eq!(shaper.heterochiral_len(), 4);

        // Step airtime damping until Besov norm subsides within duty_cycle_besov_collar.
        let mut ticks = 0usize;
        while shaper.besov_airtime_norm() > shaper.config().duty_cycle_besov_collar && ticks < 32 {
            shaper.tick_airtime();
            ticks += 1;
        }
        assert!(ticks > 0 && ticks < 32);
        assert!(shaper.besov_airtime_norm() <= shaper.config().duty_cycle_besov_collar);

        // Bulk packets now drain in FIFO order over PoloidalLocal.
        let mut drained = Vec::new();
        while let Some(pkt) = shaper.poll_next(profile) {
            assert_eq!(pkt.lane, ChiralTrafficLane::HeterochiralPoloidal);
            assert_eq!(pkt.routing, ShaperRoutingClass::PoloidalLocal);
            assert_eq!(pkt.fragment_count, 3);
            drained.push(pkt.item);
        }
        assert_eq!(drained, vec!["bulk-1", "bulk-2", "bulk-3", "bulk-4"]);
        assert!(matches!(
            shaper.poll_outcome(profile),
            ShaperPollOutcome::Idle { .. }
        ));
    }

    #[test]
    fn queue_limits_fail_closed_independently_per_chiral_lane() {
        let cfg = ChiralAirtimeShaperConfig {
            max_homochiral_queue: 2,
            max_heterochiral_queue: 2,
            ..ChiralAirtimeShaperConfig::default()
        };
        let mut shaper: ChiralAirtimeShaper<u32> =
            ChiralAirtimeShaper::new(RadioMtuProfile::Reticulum500, cfg);

        assert!(
            shaper
                .enqueue(RadioPayloadKind::AuthCell640, 640, 1)
                .is_ok()
        );
        assert!(
            shaper
                .enqueue(RadioPayloadKind::OracleReport, 300, 2)
                .is_ok()
        );
        assert_eq!(
            shaper.enqueue(RadioPayloadKind::AuthReceipt640, 640, 3),
            Err(ShaperEnqueueError::HeterochiralQueueFull { limit: 2 })
        );

        // Full heterochiral queue MUST NOT block homochiral Gossip256 enqueue!
        assert!(
            shaper
                .enqueue(RadioPayloadKind::Gossip256, 256, 100)
                .is_ok()
        );
        assert!(
            shaper
                .enqueue(RadioPayloadKind::Gossip256, 256, 101)
                .is_ok()
        );
        assert_eq!(
            shaper.enqueue(RadioPayloadKind::Gossip256, 256, 102),
            Err(ShaperEnqueueError::HomochiralQueueFull { limit: 2 })
        );
    }

    #[test]
    fn select_route_peers_maps_chiral_lanes_to_toroidal_and_poloidal_neighbors() {
        let peers: BTreeSet<u64> = [10, 20, 30, 40, 50, 60, 70].into_iter().collect();
        let topo = HelicalTorusTopology::new(&peers, 2).expect("valid C_7(1, 2) torus");

        // Index 0 is peer 10: poloidal ±1 -> [20, 70], toroidal ±2 -> [30, 60].
        assert_eq!(
            select_route_peers(&topo, 10, ChiralTrafficLane::HomochiralToroidal),
            Some([30, 60])
        );
        assert_eq!(
            select_route_peers(&topo, 10, ChiralTrafficLane::HeterochiralPoloidal),
            Some([20, 70])
        );
        assert_eq!(
            select_route_peers(&topo, 999, ChiralTrafficLane::HomochiralToroidal),
            None
        );
    }
}
