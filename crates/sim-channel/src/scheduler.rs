//! Virtual-nanosecond discrete-event scheduler and WAN partition schedules.
//!
//! All timestamps are deterministic virtual nanoseconds (`u64`), with strict
//! deterministic tie-breaking by `(time_ns, event_id)`. No wall-clock APIs are used.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use serde::{Deserialize, Serialize};
use sim_core::Did;

/// Virtual nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;
/// Virtual nanoseconds per minute.
pub const NS_PER_MIN: u64 = 60 * NS_PER_SEC;
/// Virtual nanoseconds per hour.
pub const NS_PER_HOUR: u64 = 60 * NS_PER_MIN;
/// Virtual nanoseconds per day (24 hours).
pub const NS_PER_DAY: u64 = 24 * NS_PER_HOUR;
/// Default simulation horizon in virtual days.
pub const SIM_DURATION_DAYS: u64 = 30;
/// Default simulation horizon in virtual nanoseconds (30 days = 720 hours).
pub const SIM_DURATION_NS: u64 = SIM_DURATION_DAYS * NS_PER_DAY;

/// Node operational / fault state in distributed fault-injection scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeFault {
    Healthy,
    Byzantine,
    ByzantineRootHolder,
    Lost,
    Offline,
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

    /// Schedule an event at virtual time `time_ns`, returning its unique monotonic `event_id`.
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

    /// Pop the next earliest event (tie-broken by ascending `event_id`) and advance `now_ns`.
    pub fn pop_next(&mut self) -> Option<ScheduledEvent> {
        let ev = self.heap.pop()?;
        self.now_ns = ev.time_ns;
        Some(ev)
    }

    /// Peek at the timestamp of the next scheduled event without advancing the clock.
    #[must_use]
    pub fn peek_time_ns(&self) -> Option<u64> {
        self.heap.peek().map(|e| e.time_ns)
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

    /// Reset the scheduler to virtual time zero.
    pub fn clear(&mut self) {
        self.heap.clear();
        self.next_event_id = 0;
        self.now_ns = 0;
    }
}

/// A half-open WAN partition outage window `[start_ns, end_ns)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionWindow {
    pub start_ns: u64,
    pub end_ns: u64,
}

impl PartitionWindow {
    #[must_use]
    pub const fn new(start_ns: u64, end_ns: u64) -> Self {
        Self { start_ns, end_ns }
    }

    #[must_use]
    pub const fn contains(self, time_ns: u64) -> bool {
        time_ns >= self.start_ns && time_ns < self.end_ns
    }

    #[must_use]
    pub const fn duration_ns(self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

/// Configurable schedule of WAN connectivity partition intervals across the simulation timeline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionSchedule {
    windows: Vec<PartitionWindow>,
}

impl PartitionSchedule {
    /// Construct a schedule with no WAN outages (WAN always reachable).
    #[must_use]
    pub fn always_connected() -> Self {
        Self {
            windows: Vec::new(),
        }
    }

    /// Construct a schedule from explicit outage windows (sorted deterministically).
    #[must_use]
    pub fn from_windows(mut windows: Vec<PartitionWindow>) -> Self {
        windows.sort_by_key(|w| (w.start_ns, w.end_ns));
        Self { windows }
    }

    /// Construct a schedule with a single contiguous 24-hour WAN outage starting at `start_day`.
    #[must_use]
    pub fn single_outage_24h(start_day: u64) -> Self {
        let start_ns = start_day.saturating_mul(NS_PER_DAY);
        let end_ns = start_ns.saturating_add(NS_PER_DAY);
        Self::from_windows(vec![PartitionWindow::new(start_ns, end_ns)])
    }

    /// Construct a schedule with a contiguous outage of `duration_hours` starting at `start_ns`.
    #[must_use]
    pub fn single_outage_hours(start_ns: u64, duration_hours: u64) -> Self {
        let end_ns = start_ns.saturating_add(duration_hours.saturating_mul(NS_PER_HOUR));
        Self::from_windows(vec![PartitionWindow::new(start_ns, end_ns)])
    }

    /// Return `true` iff WAN connectivity is available at virtual timestamp `time_ns`.
    #[must_use]
    pub fn is_wan_up(&self, time_ns: u64) -> bool {
        !self.windows.iter().any(|w| w.contains(time_ns))
    }

    #[must_use]
    pub fn windows(&self) -> &[PartitionWindow] {
        &self.windows
    }

    /// Enqueue `EventKind::WanPartitionToggle` boundary transitions into `scheduler`.
    pub fn enqueue_transitions(&self, scheduler: &mut EventScheduler) {
        for w in &self.windows {
            if w.end_ns > w.start_ns {
                scheduler.schedule(w.start_ns, EventKind::WanPartitionToggle { wan_up: false });
                scheduler.schedule(w.end_ns, EventKind::WanPartitionToggle { wan_up: true });
            }
        }
    }
}
