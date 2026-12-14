//! 3D daily-routine mobility generator over a 30-day virtual timeline (720 hours).
//!
//! Models personal edge daemons (wearable, phone, vehicle head unit, home hub,
//! office workstation, and stationary/ambient proximity witnesses) transitioning
//! across four spatial zones (`Home`, `CommuteGarage`, `Cafe`, `Office`).

use std::collections::BTreeMap;

use rand::Rng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sim_core::{Did, DistanceCm};

use crate::scheduler::{NS_PER_DAY, NS_PER_HOUR, NS_PER_MIN, NodeFault};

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

    #[must_use]
    pub fn distance_cm(self, other: Self) -> DistanceCm {
        let cm = (self.distance_m(other) * 100.0).round();
        if cm <= 0.0 { 0 } else { cm as u64 }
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

impl LocationZone {
    /// Nominal 3D anchor center (in meters) for each spatial zone.
    #[must_use]
    pub const fn anchor_center(self) -> Vec3 {
        match self {
            Self::Home => Vec3::new(0.0, 0.0, 1.2),
            Self::CommuteGarage => Vec3::new(15.0, 0.0, 1.0),
            Self::Cafe => Vec3::new(260.0, 45.0, 1.0),
            Self::Office => Vec3::new(500.0, 0.0, 12.0),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::CommuteGarage => "CommuteGarage",
            Self::Cafe => "Cafe",
            Self::Office => "Office",
        }
    }
}

/// Peer encounter frequency regime for CRDT anti-entropy gossip evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncounterDensity {
    Sparse,
    Dense,
}

impl EncounterDensity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sparse => "Sparse",
            Self::Dense => "Dense",
        }
    }
}

/// Logical daemon role in the personal edge mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeRole {
    Wearable,
    Phone,
    VehicleHeadUnit,
    HomeHub,
    OfficeWorkstation,
    WitnessAnchor,
    PeerRelay,
}

/// Well-known deterministic DIDs for the standard personal edge mesh topology.
pub mod standard_dids {
    use sim_core::Did;

    pub const WEARABLE: Did = 1;
    pub const PHONE: Did = 2;
    pub const VEHICLE_HEAD_UNIT: Did = 3;
    pub const HOME_HUB: Did = 4;
    pub const OFFICE_WORKSTATION: Did = 5;
    pub const WITNESS_HOME: Did = 6;
    pub const WITNESS_OFFICE: Did = 7;
    pub const WITNESS_MOBILE_BADGE: Did = 8;
    pub const PEER_RELAY_A: Did = 9;
    pub const PEER_RELAY_B: Did = 10;
    pub const PEER_RELAY_C: Did = 11;
    pub const PEER_RELAY_D: Did = 12;
}

/// Stateful node entry tracked by the 3D mobility generator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimNode {
    pub did: Did,
    pub role: NodeRole,
    pub zone: LocationZone,
    pub position: Vec3,
    pub fault: NodeFault,
    pub is_mobile: bool,
}

/// Deterministic 3D daily-routine mobility generator.
#[derive(Debug, Clone)]
pub struct MobilityModel {
    nodes: BTreeMap<Did, SimNode>,
    density: EncounterDensity,
    day_schedule_jitter_ns: i64,
    last_day_index: u64,
}

impl MobilityModel {
    /// Construct the standard personal edge-daemon mesh topology for a given encounter density.
    #[must_use]
    pub fn standard_topology(density: EncounterDensity) -> Self {
        use standard_dids::*;
        let mut nodes = BTreeMap::new();

        let initial_specs = [
            (
                WEARABLE,
                NodeRole::Wearable,
                LocationZone::Home,
                Vec3::new(0.4, 0.3, 1.2),
                true,
            ),
            (
                PHONE,
                NodeRole::Phone,
                LocationZone::Home,
                Vec3::new(0.6, 0.5, 1.1),
                true,
            ),
            (
                VEHICLE_HEAD_UNIT,
                NodeRole::VehicleHeadUnit,
                LocationZone::CommuteGarage,
                Vec3::new(15.0, 0.0, 1.0),
                true,
            ),
            (
                HOME_HUB,
                NodeRole::HomeHub,
                LocationZone::Home,
                Vec3::new(1.2, 0.8, 1.2),
                false,
            ),
            (
                OFFICE_WORKSTATION,
                NodeRole::OfficeWorkstation,
                LocationZone::Office,
                Vec3::new(500.8, 0.6, 12.1),
                false,
            ),
            (
                WITNESS_HOME,
                NodeRole::WitnessAnchor,
                LocationZone::Home,
                Vec3::new(1.5, -0.5, 1.4),
                false,
            ),
            (
                WITNESS_OFFICE,
                NodeRole::WitnessAnchor,
                LocationZone::Office,
                Vec3::new(501.4, -0.4, 12.3),
                false,
            ),
            (
                WITNESS_MOBILE_BADGE,
                NodeRole::WitnessAnchor,
                LocationZone::Home,
                Vec3::new(0.5, 0.2, 1.25),
                true,
            ),
            (
                PEER_RELAY_A,
                NodeRole::PeerRelay,
                LocationZone::Home,
                Vec3::new(2.2, 1.5, 1.2),
                true,
            ),
            (
                PEER_RELAY_B,
                NodeRole::PeerRelay,
                LocationZone::Cafe,
                Vec3::new(260.8, 45.4, 1.0),
                true,
            ),
            (
                PEER_RELAY_C,
                NodeRole::PeerRelay,
                LocationZone::Office,
                Vec3::new(502.0, 1.2, 12.0),
                true,
            ),
            (
                PEER_RELAY_D,
                NodeRole::PeerRelay,
                LocationZone::CommuteGarage,
                Vec3::new(16.2, 0.8, 1.0),
                true,
            ),
        ];

        for (did, role, zone, position, is_mobile) in initial_specs {
            nodes.insert(
                did,
                SimNode {
                    did,
                    role,
                    zone,
                    position,
                    fault: NodeFault::Healthy,
                    is_mobile,
                },
            );
        }

        Self {
            nodes,
            density,
            day_schedule_jitter_ns: 0,
            last_day_index: u64::MAX,
        }
    }

    #[must_use]
    pub const fn density(&self) -> EncounterDensity {
        self.density
    }

    #[must_use]
    pub fn nodes(&self) -> &BTreeMap<Did, SimNode> {
        &self.nodes
    }

    #[must_use]
    pub fn node(&self, did: Did) -> Option<&SimNode> {
        self.nodes.get(&did)
    }

    /// Update the fault status of node `did`.
    pub fn set_fault(&mut self, did: Did, fault: NodeFault) {
        if let Some(node) = self.nodes.get_mut(&did) {
            node.fault = fault;
        }
    }

    /// Return all DIDs currently registered in deterministic ascending order.
    #[must_use]
    pub fn all_dids(&self) -> Vec<Did> {
        self.nodes.keys().copied().collect()
    }

    /// Compute the 3D Euclidean distance in centimeters between two nodes.
    #[must_use]
    pub fn distance_cm(&self, a: Did, b: Did) -> Option<DistanceCm> {
        let na = self.nodes.get(&a)?;
        let nb = self.nodes.get(&b)?;
        Some(na.position.distance_cm(nb.position))
    }

    /// Compute the 3D Euclidean distance in meters between two nodes.
    #[must_use]
    pub fn distance_m(&self, a: Did, b: Did) -> Option<f64> {
        let na = self.nodes.get(&a)?;
        let nb = self.nodes.get(&b)?;
        Some(na.position.distance_m(nb.position))
    }

    /// Determine the primary user's daily-routine zone at virtual time `time_ns`.
    #[must_use]
    pub fn primary_zone_at(&self, time_ns: u64) -> LocationZone {
        let tod_raw = (time_ns % NS_PER_DAY) as i64 + self.day_schedule_jitter_ns;
        let tod_ns = tod_raw.rem_euclid(NS_PER_DAY as i64) as u64;

        let morning_commute_start = 7 * NS_PER_HOUR + 30 * NS_PER_MIN;
        let office_start = 8 * NS_PER_HOUR + 30 * NS_PER_MIN;
        let cafe_start = 12 * NS_PER_HOUR;
        let afternoon_office_start = 13 * NS_PER_HOUR;
        let evening_commute_start = 17 * NS_PER_HOUR + 30 * NS_PER_MIN;
        let evening_home_start = 18 * NS_PER_HOUR + 30 * NS_PER_MIN;

        if tod_ns < morning_commute_start {
            LocationZone::Home
        } else if tod_ns < office_start {
            LocationZone::CommuteGarage
        } else if tod_ns < cafe_start {
            LocationZone::Office
        } else if tod_ns < afternoon_office_start {
            LocationZone::Cafe
        } else if tod_ns < evening_commute_start {
            LocationZone::Office
        } else if tod_ns < evening_home_start {
            LocationZone::CommuteGarage
        } else {
            LocationZone::Home
        }
    }

    /// Advance all mobile nodes to virtual timestamp `time_ns` using `rng` and return
    /// all deterministic peer pairs `(a, b)` (`a < b`) within `gossip_radius_m`.
    pub fn step(
        &mut self,
        time_ns: u64,
        gossip_radius_m: f64,
        rng: &mut ChaCha8Rng,
    ) -> Vec<(Did, Did)> {
        use standard_dids::*;

        let day_index = time_ns / NS_PER_DAY;
        if day_index != self.last_day_index {
            self.last_day_index = day_index;
            // +/- 10 minutes daily routine start jitter.
            let jitter_min: i64 = rng.gen_range(-10..=10);
            self.day_schedule_jitter_ns = jitter_min * (NS_PER_MIN as i64);
        }

        let primary_zone = self.primary_zone_at(time_ns);
        let center = primary_zone.anchor_center();

        // Update personal mobile nodes (Wearable, Phone, Mobile Witness Badge).
        for did in [WEARABLE, PHONE, WITNESS_MOBILE_BADGE] {
            if let Some(node) = self.nodes.get_mut(&did) {
                if node.fault == NodeFault::Lost {
                    // Lost device remains stationary at its last recorded coordinate.
                    continue;
                }
                let jitter_x: f64 = rng.gen_range(-0.6..=0.6);
                let jitter_y: f64 = rng.gen_range(-0.6..=0.6);
                let jitter_z: f64 = rng.gen_range(-0.15..=0.15);
                node.zone = primary_zone;
                node.position = Vec3::new(
                    center.x + jitter_x,
                    center.y + jitter_y,
                    center.z + jitter_z,
                );
            }
        }

        // Update VehicleHeadUnit: co-located during commute, parked near garage/office otherwise.
        if let Some(vehicle) = self.nodes.get_mut(&VEHICLE_HEAD_UNIT) {
            let (v_zone, v_pos) = match primary_zone {
                LocationZone::Home => (LocationZone::CommuteGarage, Vec3::new(15.0, 0.0, 1.0)),
                LocationZone::CommuteGarage => (
                    LocationZone::CommuteGarage,
                    Vec3::new(
                        center.x + rng.gen_range(-0.4..=0.4),
                        center.y + rng.gen_range(-0.4..=0.4),
                        1.0,
                    ),
                ),
                LocationZone::Office | LocationZone::Cafe => {
                    (LocationZone::Office, Vec3::new(515.0, 8.0, 1.0))
                }
            };
            vehicle.zone = v_zone;
            vehicle.position = v_pos;
        }

        // Update ambient peer relays based on EncounterDensity.
        // Dense: relays circulate rapidly across all 4 zones (high gossip encounter rate).
        // Sparse: relays stay mostly separated with occasional periodic crossings.
        let slot_dense = (time_ns / (5 * NS_PER_MIN)) % 4;
        let slot_sparse = (time_ns / (2 * NS_PER_HOUR)) % 8;
        let zones = [
            LocationZone::Home,
            LocationZone::CommuteGarage,
            LocationZone::Cafe,
            LocationZone::Office,
        ];

        for (idx, did) in [PEER_RELAY_A, PEER_RELAY_B, PEER_RELAY_C, PEER_RELAY_D]
            .into_iter()
            .enumerate()
        {
            if let Some(relay) = self.nodes.get_mut(&did) {
                match self.density {
                    EncounterDensity::Dense => {
                        let target_zone = zones[((slot_dense as usize) + idx) % 4];
                        let zc = target_zone.anchor_center();
                        relay.zone = target_zone;
                        relay.position = Vec3::new(
                            zc.x + rng.gen_range(-3.0..=3.0),
                            zc.y + rng.gen_range(-3.0..=3.0),
                            zc.z,
                        );
                    }
                    EncounterDensity::Sparse => {
                        // In sparse mode, relays linger far (25 m offset) from hubs most of the
                        // time and cross into gossip range only during brief 1-in-8 windows.
                        let base_zone = zones[idx];
                        let zc = base_zone.anchor_center();
                        let active_crossing = ((slot_sparse as usize) + idx).is_multiple_of(8);
                        if active_crossing {
                            let cross_zone = zones[((slot_sparse as usize) / 2 + idx) % 4];
                            let cc = cross_zone.anchor_center();
                            relay.zone = cross_zone;
                            relay.position = Vec3::new(
                                cc.x + rng.gen_range(-2.5..=2.5),
                                cc.y + rng.gen_range(-2.5..=2.5),
                                cc.z,
                            );
                        } else {
                            relay.zone = base_zone;
                            relay.position = Vec3::new(zc.x + 28.0, zc.y + 18.0, zc.z);
                        }
                    }
                }
            }
        }

        self.pairs_within_radius(gossip_radius_m)
    }

    /// Deterministically enumerate all pairs `(a, b)` with `a < b` whose 3D distance
    /// is at most `radius_m` and neither node is `NodeFault::Offline`.
    #[must_use]
    pub fn pairs_within_radius(&self, radius_m: f64) -> Vec<(Did, Did)> {
        let dids: Vec<Did> = self.nodes.keys().copied().collect();
        let mut pairs = Vec::new();
        for i in 0..dids.len() {
            let a = dids[i];
            let na = &self.nodes[&a];
            if na.fault == NodeFault::Offline {
                continue;
            }
            for &b in &dids[(i + 1)..] {
                let nb = &self.nodes[&b];
                if nb.fault == NodeFault::Offline {
                    continue;
                }
                if na.position.distance_m(nb.position) <= radius_m {
                    pairs.push((a, b));
                }
            }
        }
        pairs
    }
}
