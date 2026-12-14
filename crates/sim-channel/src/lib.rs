//! `sim-channel` — Frozen Phase 0 discrete-event virtual clock, 3D mobility,
//! stochastic UWB ranging, and opportunistic CRDT gossip contract types.
//!
//! Phase 1 (`rust-sim-eval`) will implement the full 30-day mobility engine,
//! ranging error distributions, and anti-entropy gossip scheduler.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use serde::{Deserialize, Serialize};
use sim_core::Did;

/// 3D spatial coordinate in meters.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Vec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Vec3 {
    #[must_use]
    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub fn distance_m(self, other: Self) -> f64 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        (dx * dx + dy * dy + dz * dz).sqrt()
    }
}

/// Daily-routine mobility zones across the 30-day virtual timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LocationZone {
    Home,
    CommuteGarage,
    Cafe,
    Office,
}

/// Stochastic ranging error profiles (IEEE 802.15.4z HRP UWB literature parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RangingProfile {
    BaselineHrp,
    TimeHoppedDsTwr,
    MultiWitnessQuorum { k: usize, n: usize },
}

/// Node operational / fault state in distributed fault-injection scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeFault {
    Healthy,
    Byzantine,
    Lost,
    Offline,
}

/// Opportunistic BLE/UWB-range CRDT anti-entropy gossip configuration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GossipConfig {
    pub gossip_radius_m: f64,
    pub sync_interval_ns: u64,
    pub wan_connected: bool,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            gossip_radius_m: 10.0,
            sync_interval_ns: 5_000_000_000,
            wan_connected: true,
        }
    }
}

/// Deterministic discrete-event payload kinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    MobilityTick,
    GossipExchange { peer_a: Did, peer_b: Did },
    IntentSubmission { actor: Did, target: Did },
    WanPartitionToggle { wan_up: bool },
    FaultTransition { actor: Did, fault: NodeFault },
}

/// Deterministic virtual-nanosecond scheduled event with monotonic tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledEvent {
    pub time_ns: u64,
    pub event_id: u64,
    pub kind: EventKind,
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse order for min-heap behavior in `BinaryHeap`.
        other
            .time_ns
            .cmp(&self.time_ns)
            .then_with(|| other.event_id.cmp(&self.event_id))
    }
}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Virtual-clock discrete-event min-heap scheduler.
#[derive(Debug, Default)]
pub struct EventScheduler {
    heap: BinaryHeap<ScheduledEvent>,
    next_event_id: u64,
    now_ns: u64,
}

impl EventScheduler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn schedule(&mut self, time_ns: u64, kind: EventKind) -> u64 {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        self.heap.push(ScheduledEvent {
            time_ns,
            event_id: id,
            kind,
        });
        id
    }

    pub fn pop_next(&mut self) -> Option<ScheduledEvent> {
        let ev = self.heap.pop()?;
        self.now_ns = ev.time_ns;
        Some(ev)
    }

    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}
