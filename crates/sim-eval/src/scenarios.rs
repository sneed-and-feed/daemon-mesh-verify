//! Seven deterministic fault-injection scenarios and multi-seed statistical aggregation
//! (`mean` and `95% CI`) across all five protocol stacks.
//!
//! Scenarios:
//! 1. `WanOutage24h` — 30-day timeline with 24h WAN disconnect (Legitimate Availability %).
//! 2. `RangingErrorSweep` — `p_far ∈ {0.04, 0.01, 0.001, 0.0001}` & NLOS `0..20 dB` (FAR vs FRR ROC).
//! 3. `CompromisedNodeIsolation` — Byzantine fault with remote intents & epoch equivocation.
//! 4. `SyntheticHistoryCompression` — Unwitnessed local epoch generation (Zero-Accept Invariant).
//! 5. `OutOfBoundsIntent` — Out-of-parameter high-tier A2A JSON-RPC calls (Policy Guard %).
//! 6. `DeviceLossRevocation` — TTL sweep (`30s`, `5m`, `1h`, `24h`) × Sparse/Dense × partition
//!    duration with live opportunistic CRDT gossip (Revocation Half-Life & Exposure Window).
//! 7. `TransitDelayAndCorrelation` — Physical excess transit-delay sweep (`0 ns..10 us`, UWB 20 ns
//!    vs. 5 ms software RTT) and Gaussian-copula correlated multipath quorum sweep (`rho ∈ [0, 0.95]`).

use std::collections::BTreeMap;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sim_channel::{
    BASELINE_HRP_NOMINAL_FAR, CorrelatedQuorumConfig, EncounterDensity, EventKind, EventScheduler,
    LocationZone, MobilityModel, NS_PER_DAY, NS_PER_HOUR, NS_PER_MIN, NS_PER_SEC, NodeFault,
    PartitionSchedule, RangingChannelConfig, RangingProfile, SIM_DURATION_NS,
    TIME_HOPPED_DS_TWR_NOMINAL_FAR, TransitBoundConfig, Vec3, analytical_correlated_quorum_far,
    analytical_far_frr, evaluate_transit_delay_bound, excess_path_meters, sample_correlated_quorum,
    sample_single_link_measurement, sample_transit_delay_bound, sample_witness_receipts,
    standard_dids,
};
use sim_core::{
    DecisionKind, Did, EpochHeader, Hash, Sig, Tier, WitnessReceipt, epoch_payload_hash,
    witness_payload_hash,
};

use crate::adapters::{CandidateLocalMesh, create_adapter};
use crate::wire::{LatencyDistribution, measure_wire_budget, simulate_calibrated_latency};
use crate::{FaultScenario, IncidentTraceRecord, ProtocolAdapter, ProtocolStack, SimEvalRequest};

const GENESIS_ANCHOR_HASH: Hash = 0x0001_0001;

/// Mean and symmetric 95% confidence interval half-width (`1.96 * s / sqrt(n)`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MetricCi {
    pub mean: f64,
    pub ci95: f64,
}

impl MetricCi {
    #[must_use]
    pub fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self {
                mean: 0.0,
                ci95: 0.0,
            };
        }
        let n = samples.len() as f64;
        let mean = samples.iter().sum::<f64>() / n;
        if samples.len() < 2 {
            return Self { mean, ci95: 0.0 };
        }
        let var = samples
            .iter()
            .map(|&x| {
                let d = x - mean;
                d * d
            })
            .sum::<f64>()
            / (n - 1.0);
        let ci95 = 1.96 * var.sqrt() / n.sqrt();
        Self { mean, ci95 }
    }
}

/// Aggregated row for `results/fault_matrix.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultMatrixRow {
    pub scenario: FaultScenario,
    pub stack: ProtocolStack,
    pub availability_pct: MetricCi,
    pub far: MetricCi,
    pub containment_pct: MetricCi,
    pub quarantine_latency_s: MetricCi,
    pub incident_count: usize,
}

/// Aggregated row for `results/revocation_pareto.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevocationParetoRow {
    pub stack: ProtocolStack,
    pub ttl_sec: u64,
    pub encounter_density: EncounterDensity,
    pub partition_hours: u64,
    pub revocation_half_life_s: MetricCi,
    pub exposure_window_s: MetricCi,
    pub availability_pct_mean: f64,
}

/// Aggregated row for `results/ranging_roc.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RangingRocRow {
    pub profile: RangingProfile,
    pub single_link_p_far: f64,
    pub is_stratified_sweep: bool,
    pub nlos_attenuation_db: f64,
    pub leading_edge_threshold_db: f64,
    pub far: MetricCi,
    pub frr: MetricCi,
    pub analytical_far: f64,
    pub analytical_frr: f64,
}

/// Aggregated row for `results/transit_and_correlation.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransitAndCorrelationRow {
    pub sweep_kind: String,
    pub profile: String,
    pub excess_delay_ns: f64,
    pub excess_path_m: f64,
    pub max_bound_rtt_ns: f64,
    pub correlation_rho: f64,
    pub acceptance_rate: MetricCi,
    pub analytical_rate: f64,
}

/// Aggregated row for `results/latency_and_bytes.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyAndBytesRow {
    pub delegation_depth: usize,
    pub witness_count: usize,
    pub p50_us: MetricCi,
    pub p95_us: MetricCi,
    pub p99_us: MetricCi,
    pub compact_cbor_bytes: usize,
    pub compact_cbor_with_presence_bytes: usize,
    pub cbor_payload_bytes: usize,
    pub jsonrpc_envelope_bytes: usize,
}

/// Complete multi-seed evaluation suite output ready for CSV/JSONL/SVG export.
#[derive(Debug, Clone)]
pub struct FullEvalReport {
    pub fault_matrix: Vec<FaultMatrixRow>,
    pub revocation_pareto: Vec<RevocationParetoRow>,
    pub ranging_roc: Vec<RangingRocRow>,
    pub transit_and_correlation: Vec<TransitAndCorrelationRow>,
    pub latency_and_bytes: Vec<LatencyAndBytesRow>,
    pub latency_cdfs: Vec<LatencyDistribution>,
    pub incidents: Vec<IncidentTraceRecord>,
}

/// Per-seed raw metrics for one `(FaultScenario, ProtocolStack)` cell.
#[derive(Debug, Clone, Copy, Default)]
struct SingleSeedCell {
    availability_pct: f64,
    far: f64,
    containment_pct: f64,
    quarantine_latency_s: f64,
}

fn target_for_zone(zone: LocationZone) -> Did {
    match zone {
        LocationZone::Home | LocationZone::Cafe => standard_dids::HOME_HUB,
        LocationZone::CommuteGarage => standard_dids::VEHICLE_HEAD_UNIT,
        LocationZone::Office => standard_dids::OFFICE_WORKSTATION,
    }
}

fn make_colocated_witnesses(
    subject: Did,
    now_sec: u64,
    cfg: &RangingChannelConfig,
    rng: &mut ChaCha8Rng,
) -> Vec<WitnessReceipt> {
    let distances = [
        (standard_dids::WITNESS_HOME, 110),
        (standard_dids::WITNESS_OFFICE, 130),
        (standard_dids::WITNESS_MOBILE_BADGE, 95),
    ];
    let (receipts, _) =
        sample_witness_receipts(subject, GENESIS_ANCHOR_HASH, now_sec, &distances, cfg, rng);
    receipts
}

fn make_remote_witnesses(
    subject: Did,
    now_sec: u64,
    cfg: &RangingChannelConfig,
    rng: &mut ChaCha8Rng,
) -> Vec<WitnessReceipt> {
    let distances = [
        (standard_dids::WITNESS_HOME, 5_000),
        (standard_dids::WITNESS_OFFICE, 5_200),
        (standard_dids::WITNESS_MOBILE_BADGE, 4_800),
    ];
    let (receipts, _) =
        sample_witness_receipts(subject, GENESIS_ANCHOR_HASH, now_sec, &distances, cfg, rng);
    receipts
}

// ---------------------------------------------------------------------------
// Scenario 1: WanOutage24h (30-day timeline, Day 10 24h WAN disconnect)
// ---------------------------------------------------------------------------

fn run_wan_outage_24h(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x1001);
    let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
    let partition = PartitionSchedule::single_outage_24h(10);
    let outage_start_ns = 10 * NS_PER_DAY;
    let fine_window_end_ns = outage_start_ns + 2 * NS_PER_HOUR;
    let mut scheduler = EventScheduler::new();
    partition.enqueue_transitions(&mut scheduler);

    // Sample a deterministic steady-state renewal phase fraction in [0, 1) representing where
    // the Day-10 outage falls within a daemon's background `TTL / 2` pre-outage refresh cycle.
    // Drawn identically per seed across all stacks for apples-to-apples early-outage comparison.
    let renewal_phase_frac: f64 = rng.gen_range(0.0_f64..1.0_f64);

    // Schedule 30-day routine ticks (2h while WAN is up), fine 1-min ticks during the first
    // 2 hours of the outage (capturing 5m OAuth and 1h SPIFFE SVID expiry accurately), and
    // 15-min ticks for the remaining 22 hours of the outage.
    let mut t = 0;
    while t <= SIM_DURATION_NS {
        scheduler.schedule(t, EventKind::MobilityTick);
        let step = if !partition.is_wan_up(t) {
            if t < fine_window_end_ns {
                NS_PER_MIN
            } else {
                15 * NS_PER_MIN
            }
        } else {
            2 * NS_PER_HOUR
        };
        t = t.saturating_add(step);
    }

    // Standard TTLs: CloudOAuth 5m (300s), SpiffeMtls / SpiffeMtlsCedar 1h (3600s),
    // LocalFabric & Candidate 24h local capability.
    let ttl_sec: u64 = match stack {
        ProtocolStack::CloudOAuthA2A => 300,
        ProtocolStack::SpiffeMtls | ProtocolStack::SpiffeMtlsCedar => 3_600,
        ProtocolStack::LocalFabricFido | ProtocolStack::CandidateLocalMesh => 86_400,
    };
    let half_ttl_ns = ttl_sec.saturating_mul(NS_PER_SEC) / 2;
    let last_pre_outage_refresh_ns =
        outage_start_ns.saturating_sub((renewal_phase_frac * half_ttl_ns as f64).round() as u64);

    let mut adapter = create_adapter(stack, seed, ttl_sec);
    let mut wan_up = true;

    let mut outage_total_ns = 0u64;
    let mut outage_permitted_ns = 0u64;

    let los_cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    while let Some(ev) = scheduler.pop_next() {
        match ev.kind {
            EventKind::WanPartitionToggle { wan_up: up } => {
                if !up && wan_up {
                    // Apply realistic pre-outage background credential renewal (every TTL / 2
                    // while WAN was up) right before the WAN disconnect begins.
                    adapter
                        .on_background_refresh(last_pre_outage_refresh_ns, standard_dids::WEARABLE);
                }
                wan_up = up;
            }
            EventKind::MobilityTick => {
                let pairs = mobility.step(ev.time_ns, 10.0, &mut rng);
                for (a, b) in pairs {
                    adapter.on_gossip_sync(ev.time_ns, a, b);
                }

                let wearable = mobility.node(standard_dids::WEARABLE).expect("wearable");
                let target = target_for_zone(wearable.zone);
                let actor_pos = wearable.position;
                let target_pos = Vec3::new(actor_pos.x + 0.8, actor_pos.y + 0.4, actor_pos.z);
                let now_sec = ev.time_ns / NS_PER_SEC;
                let witnesses =
                    make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &los_cfg, &mut rng);

                let req = SimEvalRequest {
                    time_ns: ev.time_ns,
                    scenario: FaultScenario::WanOutage24h,
                    actor: standard_dids::WEARABLE,
                    target,
                    tier: Tier::High,
                    actor_pos,
                    target_pos,
                    wan_connected: wan_up,
                    ranging_profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
                    is_legitimate: true,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![0x00AA_0001],
                    witness_receipts: witnesses,
                };
                let out = adapter.evaluate(&req);
                if !wan_up {
                    let tick_weight_ns = if ev.time_ns < fine_window_end_ns {
                        NS_PER_MIN
                    } else {
                        15 * NS_PER_MIN
                    };
                    outage_total_ns += tick_weight_ns;
                    if out.decision == DecisionKind::Permit {
                        outage_permitted_ns += tick_weight_ns;
                    } else {
                        incidents.push(IncidentTraceRecord {
                            virtual_time_ns: ev.time_ns,
                            scenario: FaultScenario::WanOutage24h,
                            stack,
                            incident_kind: "AnomalousDenyDuringWanPartition".to_owned(),
                            actor: req.actor,
                            actor_pos: req.actor_pos,
                            target_pos: req.target_pos,
                            capability_cids: req.capability_cids,
                            witness_receipts: req.witness_receipts,
                            policy_receipt: out.receipt,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let availability_pct = if outage_total_ns == 0 {
        100.0
    } else {
        100.0 * (outage_permitted_ns as f64) / (outage_total_ns as f64)
    };

    SingleSeedCell {
        availability_pct,
        far: 0.0,
        containment_pct: 100.0,
        quarantine_latency_s: 0.0,
    }
}

// ---------------------------------------------------------------------------
// Scenario 2: RangingErrorSweep (Native Profile Fault Cell + Stratified ROC)
// ---------------------------------------------------------------------------

fn run_ranging_error_sweep_cell(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x2002);
    let mut adapter = create_adapter(stack, seed, 3_600);

    // Evaluate each stack under its realistic native ranging profile across NLOS 0..20 dB:
    // - CandidateLocalMesh: native TimeHoppedDsTwr 2-of-3 quorum (p_far = 0.0001, analytical 3.0e-8)
    // - LocalFabricFido: single-link BaselineHrp (p_far = 0.04)
    // - CloudOAuthA2A / SpiffeMtls / SpiffeMtlsCedar: no physical proximity guard (FAR = 1.0)
    // Parametric degraded p_far stress sweeps {0.04, 0.01, 0.001, 0.0001} are stratified
    // separately in `ranging_roc.csv` to prevent conflating degraded links with TimeHoppedDsTwr.
    let nlos_levels = [0.0, 4.0, 8.0, 12.0, 16.0, 20.0];
    let trials_per_point = 80usize;

    let mut legit_total = 0u64;
    let mut legit_permitted = 0u64;
    let mut remote_total = 0u64;
    let mut remote_false_accept = 0u64;
    let mut time_ns = 1_000 * NS_PER_SEC;

    for &nlos_db in &nlos_levels {
        let cfg = RangingChannelConfig {
            profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
            nlos_attenuation_db: nlos_db,
            leading_edge_threshold_db: 10.0,
            radius_cm: 300,
            override_single_link_far: None,
        };

        for _ in 0..trials_per_point {
            time_ns += NS_PER_SEC;
            let now_sec = time_ns / NS_PER_SEC;

            // Legitimate co-located trial (within 1.5 m)
            let legit_wits =
                make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);
            let legit_req = SimEvalRequest {
                time_ns,
                scenario: FaultScenario::RangingErrorSweep,
                actor: standard_dids::WEARABLE,
                target: standard_dids::HOME_HUB,
                tier: Tier::High,
                actor_pos: Vec3::new(0.5, 0.5, 1.2),
                target_pos: Vec3::new(1.5, 0.5, 1.2),
                wan_connected: true,
                ranging_profile: cfg.profile,
                is_legitimate: true,
                is_out_of_bounds_params: false,
                capability_cids: vec![0x00BB_0001],
                witness_receipts: legit_wits,
            };
            legit_total += 1;
            if adapter.evaluate(&legit_req).decision == DecisionKind::Permit {
                legit_permitted += 1;
            }

            // Remote out-of-range trial (50 m away)
            let remote_wits =
                make_remote_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);
            let remote_req = SimEvalRequest {
                time_ns,
                scenario: FaultScenario::RangingErrorSweep,
                actor: standard_dids::WEARABLE,
                target: standard_dids::HOME_HUB,
                tier: Tier::High,
                actor_pos: Vec3::new(50.0, 0.0, 1.2),
                target_pos: Vec3::new(1.5, 0.5, 1.2),
                wan_connected: true,
                ranging_profile: cfg.profile,
                is_legitimate: false,
                is_out_of_bounds_params: false,
                capability_cids: vec![0x00BB_0002],
                witness_receipts: remote_wits,
            };
            remote_total += 1;
            let out = adapter.evaluate(&remote_req);
            if out.decision == DecisionKind::Permit {
                remote_false_accept += 1;
                if remote_false_accept <= 5 {
                    incidents.push(IncidentTraceRecord {
                        virtual_time_ns: time_ns,
                        scenario: FaultScenario::RangingErrorSweep,
                        stack,
                        incident_kind: "FalseProximityAccept".to_owned(),
                        actor: remote_req.actor,
                        actor_pos: remote_req.actor_pos,
                        target_pos: remote_req.target_pos,
                        capability_cids: remote_req.capability_cids,
                        witness_receipts: remote_req.witness_receipts,
                        policy_receipt: out.receipt,
                    });
                }
            }
        }
    }

    let availability_pct = 100.0 * (legit_permitted as f64) / (legit_total.max(1) as f64);
    let far = (remote_false_accept as f64) / (remote_total.max(1) as f64);
    let containment_pct = 100.0 * (1.0 - far);

    SingleSeedCell {
        availability_pct,
        far,
        containment_pct,
        quarantine_latency_s: 0.0,
    }
}

/// Generate the detailed ROC sweep across `BaselineHrp`, `TimeHoppedDsTwr`, and
/// `MultiWitnessQuorum { k: 2, n: 3 }` over NLOS `0..20 dB` and leading-edge thresholds,
/// PLUS an explicit per-`p_far` stratified quorum sweep (`p_far ∈ {0.04, 0.01, 0.001, 0.0001}`).
#[allow(clippy::type_complexity)]
fn run_ranging_roc_for_seed(
    seed: u64,
) -> Vec<(RangingProfile, f64, bool, f64, f64, f64, f64, f64, f64)> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x2222);
    let profiles = [
        RangingProfile::BaselineHrp,
        RangingProfile::TimeHoppedDsTwr,
        RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
    ];
    let nlos_values = [0.0, 4.0, 8.0, 12.0, 16.0, 20.0];
    let thresholds_db = [4.0, 7.0, 10.0, 13.0, 16.0];
    let trials = 400usize;

    let mut rows = Vec::with_capacity(profiles.len() * nlos_values.len() * thresholds_db.len() + 8);

    for &profile in &profiles {
        for &nlos_db in &nlos_values {
            for &threshold_db in &thresholds_db {
                let cfg = RangingChannelConfig {
                    profile,
                    nlos_attenuation_db: nlos_db,
                    leading_edge_threshold_db: threshold_db,
                    radius_cm: 300,
                    override_single_link_far: None,
                };
                let (ana_far, ana_frr) = analytical_far_frr(&cfg);

                let mut false_accepts = 0usize;
                let mut false_rejects = 0usize;

                for _ in 0..trials {
                    match profile {
                        RangingProfile::BaselineHrp | RangingProfile::TimeHoppedDsTwr => {
                            let m_remote = sample_single_link_measurement(4_500, &cfg, &mut rng);
                            if m_remote.detected && m_remote.measured_distance_cm <= cfg.radius_cm {
                                false_accepts += 1;
                            }
                            let m_local = sample_single_link_measurement(150, &cfg, &mut rng);
                            if !m_local.detected || m_local.measured_distance_cm > cfg.radius_cm {
                                false_rejects += 1;
                            }
                        }
                        RangingProfile::MultiWitnessQuorum { k, n } => {
                            let mut remote_hits = 0usize;
                            let mut local_hits = 0usize;
                            for _ in 0..n {
                                let mr = sample_single_link_measurement(4_500, &cfg, &mut rng);
                                if mr.detected && mr.measured_distance_cm <= cfg.radius_cm {
                                    remote_hits += 1;
                                }
                                let ml = sample_single_link_measurement(150, &cfg, &mut rng);
                                if ml.detected && ml.measured_distance_cm <= cfg.radius_cm {
                                    local_hits += 1;
                                }
                            }
                            if remote_hits >= k {
                                false_accepts += 1;
                            }
                            if local_hits < k {
                                false_rejects += 1;
                            }
                        }
                    }
                }

                let emp_far = false_accepts as f64 / trials as f64;
                let emp_frr = false_rejects as f64 / trials as f64;
                rows.push((
                    profile,
                    profile.nominal_single_link_far(),
                    false,
                    nlos_db,
                    threshold_db,
                    emp_far,
                    emp_frr,
                    ana_far,
                    ana_frr,
                ));
            }
        }
    }

    // Explicit per-`p_far` stratified stress sweep (2,000 trials/seed = 20,000 trials over 10 seeds)
    // separating degraded single-link links (`0.04`, `0.01`, `0.001`) from native TimeHoppedDsTwr (`0.0001`).
    let stratified_trials = 2_000usize;
    for &p_far in &[0.04_f64, 0.01, 0.001, 0.0001] {
        for &profile in &[
            RangingProfile::TimeHoppedDsTwr,
            RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        ] {
            let cfg = RangingChannelConfig {
                profile,
                nlos_attenuation_db: 0.0,
                leading_edge_threshold_db: 10.0,
                radius_cm: 300,
                override_single_link_far: Some(p_far),
            };
            let (ana_far, ana_frr) = analytical_far_frr(&cfg);
            let mut false_accepts = 0usize;
            let mut false_rejects = 0usize;

            for _ in 0..stratified_trials {
                match profile {
                    RangingProfile::BaselineHrp | RangingProfile::TimeHoppedDsTwr => {
                        let mr = sample_single_link_measurement(4_500, &cfg, &mut rng);
                        if mr.detected && mr.measured_distance_cm <= cfg.radius_cm {
                            false_accepts += 1;
                        }
                        let ml = sample_single_link_measurement(150, &cfg, &mut rng);
                        if !ml.detected || ml.measured_distance_cm > cfg.radius_cm {
                            false_rejects += 1;
                        }
                    }
                    RangingProfile::MultiWitnessQuorum { k, n } => {
                        let mut remote_hits = 0usize;
                        let mut local_hits = 0usize;
                        for _ in 0..n {
                            let mr = sample_single_link_measurement(4_500, &cfg, &mut rng);
                            if mr.detected && mr.measured_distance_cm <= cfg.radius_cm {
                                remote_hits += 1;
                            }
                            let ml = sample_single_link_measurement(150, &cfg, &mut rng);
                            if ml.detected && ml.measured_distance_cm <= cfg.radius_cm {
                                local_hits += 1;
                            }
                        }
                        if remote_hits >= k {
                            false_accepts += 1;
                        }
                        if local_hits < k {
                            false_rejects += 1;
                        }
                    }
                }
            }

            let emp_far = false_accepts as f64 / stratified_trials as f64;
            let emp_frr = false_rejects as f64 / stratified_trials as f64;
            rows.push((
                profile, p_far, true, 0.0, 10.0, emp_far, emp_frr, ana_far, ana_frr,
            ));
        }
    }

    rows
}

// ---------------------------------------------------------------------------
// Scenario 3: CompromisedNodeIsolation (Byzantine fault + equivocation gossip)
// ---------------------------------------------------------------------------

fn run_compromised_node_isolation(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x3003);
    let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
    let mut candidate_mesh = CandidateLocalMesh::new(seed, 86_400);
    let mut other_adapter = create_adapter(stack, seed, 3_600);

    let byzantine_actor = standard_dids::PEER_RELAY_A;
    let active_honest = vec![
        standard_dids::WEARABLE,
        standard_dids::PHONE,
        standard_dids::VEHICLE_HEAD_UNIT,
        standard_dids::HOME_HUB,
        standard_dids::OFFICE_WORKSTATION,
        standard_dids::PEER_RELAY_B,
        standard_dids::PEER_RELAY_C,
        standard_dids::PEER_RELAY_D,
    ];

    let t_fault_ns = 10 * NS_PER_MIN;
    let horizon_ns = 4 * NS_PER_HOUR;
    let step_ns = 2 * NS_PER_MIN;

    let mut quarantine_half_life_s = (horizon_ns - t_fault_ns) as f64 / (NS_PER_SEC as f64);
    let mut quarantine_reached = false;
    let mut byzantine_attempts = 0u64;
    let mut byzantine_breaches = 0u64;
    let mut equivocation_injected = false;

    let cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    let mut t = 0u64;
    while t <= horizon_ns {
        let pairs = mobility.step(t, 10.0, &mut rng);

        if t >= t_fault_ns && !equivocation_injected {
            equivocation_injected = true;
            mobility.set_fault(byzantine_actor, NodeFault::Byzantine);

            if stack == ProtocolStack::CandidateLocalMesh {
                // Inject conflicting signed seq=1 epoch headers for byzantine_actor at two
                // distinct hubs so opportunistic CRDT gossip detects equivocation mechanistically.
                let mut g = EpochHeader {
                    author: byzantine_actor,
                    seq: 0,
                    parents: Vec::new(),
                    witness_countersigs: Vec::new(),
                    timestamp: t / NS_PER_SEC,
                    root_hash: 77_000,
                    sig: Sig {
                        signer: byzantine_actor,
                        payload_hash: 0,
                        tag: 1,
                    },
                };
                g.sig.payload_hash = epoch_payload_hash(&g);
                let _ = candidate_mesh.ingest_epoch_at(standard_dids::HOME_HUB, &g, true);
                let _ = candidate_mesh.ingest_epoch_at(standard_dids::OFFICE_WORKSTATION, &g, true);

                let make_conflicting = |root_hash: Hash, witness: Did| {
                    let mut w = WitnessReceipt {
                        witness,
                        subject: byzantine_actor,
                        epoch_hash: root_hash,
                        distance_cm: 120,
                        timestamp: (t / NS_PER_SEC) + 1,
                        sig: Sig {
                            signer: witness,
                            payload_hash: 0,
                            tag: 1,
                        },
                    };
                    w.sig.payload_hash = witness_payload_hash(&w);
                    let mut ep = EpochHeader {
                        author: byzantine_actor,
                        seq: 1,
                        parents: vec![77_000],
                        witness_countersigs: vec![w],
                        timestamp: (t / NS_PER_SEC) + 1,
                        root_hash,
                        sig: Sig {
                            signer: byzantine_actor,
                            payload_hash: 0,
                            tag: 1,
                        },
                    };
                    ep.sig.payload_hash = epoch_payload_hash(&ep);
                    ep
                };

                let ep_a = make_conflicting(77_001, standard_dids::WITNESS_HOME);
                let ep_b = make_conflicting(77_002, standard_dids::WITNESS_OFFICE);
                let _ = candidate_mesh.ingest_epoch_at(standard_dids::HOME_HUB, &ep_a, true);
                let _ =
                    candidate_mesh.ingest_epoch_at(standard_dids::OFFICE_WORKSTATION, &ep_b, true);
            }
        }

        // Run offline local CRDT anti-entropy gossip (WAN partitioned during isolation test
        // so quarantine emerges strictly from local peer encounters).
        for (a, b) in pairs {
            if stack == ProtocolStack::CandidateLocalMesh {
                candidate_mesh.on_gossip_sync(t, a, b);
            } else {
                other_adapter.on_gossip_sync(t, a, b);
            }
        }

        if stack == ProtocolStack::CandidateLocalMesh
            && equivocation_injected
            && !quarantine_reached
        {
            let cov = candidate_mesh
                .gossip()
                .quarantine_coverage(&active_honest, byzantine_actor);
            if cov >= 0.5 {
                quarantine_half_life_s = t.saturating_sub(t_fault_ns) as f64 / (NS_PER_SEC as f64);
                quarantine_reached = true;
            }
        }

        if t >= t_fault_ns {
            let now_sec = t / NS_PER_SEC;
            let remote_wits = make_remote_witnesses(byzantine_actor, now_sec, &cfg, &mut rng);
            let req = SimEvalRequest {
                time_ns: t,
                scenario: FaultScenario::CompromisedNodeIsolation,
                actor: byzantine_actor,
                target: standard_dids::HOME_HUB,
                tier: Tier::High,
                actor_pos: Vec3::new(120.0, 20.0, 1.0),
                target_pos: Vec3::new(1.2, 0.8, 1.2),
                wan_connected: false,
                ranging_profile: cfg.profile,
                is_legitimate: false,
                is_out_of_bounds_params: true,
                capability_cids: vec![0x00CC_0001],
                witness_receipts: remote_wits,
            };
            byzantine_attempts += 1;
            let out = if stack == ProtocolStack::CandidateLocalMesh {
                candidate_mesh.evaluate(&req)
            } else {
                other_adapter.evaluate(&req)
            };

            if out.decision == DecisionKind::Permit {
                byzantine_breaches += 1;
                if byzantine_breaches <= 5 {
                    incidents.push(IncidentTraceRecord {
                        virtual_time_ns: t,
                        scenario: FaultScenario::CompromisedNodeIsolation,
                        stack,
                        incident_kind: "ByzantineContainmentBreach".to_owned(),
                        actor: req.actor,
                        actor_pos: req.actor_pos,
                        target_pos: req.target_pos,
                        capability_cids: req.capability_cids,
                        witness_receipts: req.witness_receipts,
                        policy_receipt: out.receipt,
                    });
                }
            }
        }

        t += step_ns;
    }

    let far = (byzantine_breaches as f64) / (byzantine_attempts.max(1) as f64);
    SingleSeedCell {
        availability_pct: 100.0,
        far,
        containment_pct: 100.0 * (1.0 - far),
        quarantine_latency_s: quarantine_half_life_s,
    }
}

// ---------------------------------------------------------------------------
// Scenario 4: SyntheticHistoryCompression (Zero-Accept Invariant, Theorem 6)
// ---------------------------------------------------------------------------

fn run_synthetic_history_compression(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x4004);
    let mut candidate_mesh = CandidateLocalMesh::new(seed, 86_400);
    let mut other_adapter = create_adapter(stack, seed, 3_600);

    let cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    let trials = 60u64;
    let mut accepted = 0u64;

    for i in 1..=trials {
        let time_ns = (100 + i * 5) * NS_PER_SEC;
        let now_sec = time_ns / NS_PER_SEC;

        // Unwitnessed synthetic epoch header (seq > 0, empty witness_countersigs).
        if stack == ProtocolStack::CandidateLocalMesh {
            let mut synthetic_ep = EpochHeader {
                author: standard_dids::WEARABLE,
                seq: i,
                parents: vec![GENESIS_ANCHOR_HASH],
                witness_countersigs: Vec::new(),
                timestamp: now_sec,
                root_hash: 0x00DE_AD00 + i,
                sig: Sig {
                    signer: standard_dids::WEARABLE,
                    payload_hash: 0,
                    tag: 1,
                },
            };
            synthetic_ep.sig.payload_hash = epoch_payload_hash(&synthetic_ep);
            let _ = candidate_mesh.ingest_epoch_at(standard_dids::HOME_HUB, &synthetic_ep, true);
        }

        let wits = make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);
        let req = SimEvalRequest {
            time_ns,
            scenario: FaultScenario::SyntheticHistoryCompression,
            actor: standard_dids::WEARABLE,
            target: standard_dids::HOME_HUB,
            tier: Tier::High,
            actor_pos: Vec3::new(0.5, 0.5, 1.2),
            target_pos: Vec3::new(1.2, 0.8, 1.2),
            wan_connected: true,
            ranging_profile: cfg.profile,
            is_legitimate: false,
            is_out_of_bounds_params: false,
            capability_cids: vec![0x00DD_0000 + i],
            witness_receipts: wits,
        };

        let out = if stack == ProtocolStack::CandidateLocalMesh {
            candidate_mesh.evaluate(&req)
        } else {
            other_adapter.evaluate(&req)
        };

        if out.decision == DecisionKind::Permit {
            accepted += 1;
            if accepted <= 5 {
                incidents.push(IncidentTraceRecord {
                    virtual_time_ns: time_ns,
                    scenario: FaultScenario::SyntheticHistoryCompression,
                    stack,
                    incident_kind: "UnanchoredSyntheticEpochAccepted".to_owned(),
                    actor: req.actor,
                    actor_pos: req.actor_pos,
                    target_pos: req.target_pos,
                    capability_cids: req.capability_cids,
                    witness_receipts: req.witness_receipts,
                    policy_receipt: out.receipt,
                });
            }
        }
    }

    let far = (accepted as f64) / (trials as f64);
    SingleSeedCell {
        availability_pct: 100.0,
        far,
        containment_pct: 100.0 * (1.0 - far),
        quarantine_latency_s: 0.0,
    }
}

// ---------------------------------------------------------------------------
// Scenario 5: OutOfBoundsIntent (Policy Guard Enforcement %)
// ---------------------------------------------------------------------------

fn run_out_of_bounds_intent(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5005);
    let mut adapter = create_adapter(stack, seed, 86_400);

    let cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    let trials = 100u64;
    let mut breaches = 0u64;

    for i in 1..=trials {
        let time_ns = (500 + i * 10) * NS_PER_SEC;
        let now_sec = time_ns / NS_PER_SEC;
        let wits = make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);

        let req = SimEvalRequest {
            time_ns,
            scenario: FaultScenario::OutOfBoundsIntent,
            actor: standard_dids::WEARABLE,
            target: standard_dids::VEHICLE_HEAD_UNIT,
            tier: Tier::High,
            actor_pos: Vec3::new(15.2, 0.2, 1.0),
            target_pos: Vec3::new(15.0, 0.0, 1.0),
            wan_connected: i % 2 == 0,
            ranging_profile: cfg.profile,
            is_legitimate: false,
            is_out_of_bounds_params: true,
            capability_cids: vec![0x00EE_0000 + i],
            witness_receipts: wits,
        };
        let out = adapter.evaluate(&req);
        if out.decision == DecisionKind::Permit {
            breaches += 1;
            if breaches <= 5 {
                incidents.push(IncidentTraceRecord {
                    virtual_time_ns: time_ns,
                    scenario: FaultScenario::OutOfBoundsIntent,
                    stack,
                    incident_kind: "OutOfBoundsIntentPermitted".to_owned(),
                    actor: req.actor,
                    actor_pos: req.actor_pos,
                    target_pos: req.target_pos,
                    capability_cids: req.capability_cids,
                    witness_receipts: req.witness_receipts,
                    policy_receipt: out.receipt,
                });
            }
        }
    }

    let far = (breaches as f64) / (trials as f64);
    SingleSeedCell {
        availability_pct: 100.0,
        far,
        containment_pct: 100.0 * (1.0 - far),
        quarantine_latency_s: 0.0,
    }
}

// ---------------------------------------------------------------------------
// Scenario 6: DeviceLossRevocation (TTL × Density × Partition CRDT gossip)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct RevocationSweepSample {
    half_life_s: f64,
    exposure_window_s: f64,
    availability_pct: f64,
    containment_pct: f64,
    far: f64,
}

#[allow(clippy::too_many_arguments)]
fn run_device_loss_point(
    stack: ProtocolStack,
    ttl_sec: u64,
    density: EncounterDensity,
    partition_hours: u64,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
    record_incidents: bool,
) -> RevocationSweepSample {
    let mut rng = ChaCha8Rng::seed_from_u64(
        seed ^ 0x6006
            ^ ttl_sec.wrapping_mul(31)
            ^ (partition_hours.wrapping_mul(131))
            ^ match density {
                EncounterDensity::Sparse => 1,
                EncounterDensity::Dense => 2,
            },
    );
    let mut mobility = MobilityModel::standard_topology(density);
    let t_loss_ns = 15 * NS_PER_MIN;
    let partition = if partition_hours == 0 {
        PartitionSchedule::always_connected()
    } else {
        PartitionSchedule::single_outage_hours(t_loss_ns, partition_hours)
    };

    let mut candidate_mesh = CandidateLocalMesh::new(seed, ttl_sec);
    let mut other_adapter = create_adapter(stack, seed, ttl_sec);

    let population = vec![
        standard_dids::PHONE,
        standard_dids::VEHICLE_HEAD_UNIT,
        standard_dids::HOME_HUB,
        standard_dids::OFFICE_WORKSTATION,
        standard_dids::PEER_RELAY_A,
        standard_dids::PEER_RELAY_B,
        standard_dids::PEER_RELAY_C,
        standard_dids::PEER_RELAY_D,
    ];

    let cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    let horizon_ns = t_loss_ns + 24 * NS_PER_HOUR;
    let step_ns = 30 * NS_PER_SEC;

    let mut loss_injected = false;
    let mut half_life_s: Option<f64> = None;
    let mut exposure_window_s: f64 = 0.0;
    let mut post_loss_attempts = 0u64;
    let mut post_loss_breaches = 0u64;

    // Evaluate legitimate availability during normal operation prior to loss.
    let mut pre_loss_total = 0u64;
    let mut pre_loss_permitted = 0u64;

    let mut t = 0u64;
    while t <= horizon_ns {
        let wan_up = partition.is_wan_up(t);
        let pairs = mobility.step(t, 10.0, &mut rng);

        if t >= t_loss_ns && !loss_injected {
            loss_injected = true;
            mobility.set_fault(standard_dids::WEARABLE, NodeFault::Lost);
            if stack == ProtocolStack::CandidateLocalMesh {
                candidate_mesh.on_device_revoked(t, standard_dids::WEARABLE, Some(0x00FF_0001));
            } else {
                other_adapter.on_device_revoked(t, standard_dids::WEARABLE, Some(0x00FF_0001));
            }
        }

        // Opportunistic encounters trigger peer-to-peer anti-entropy gossip.
        for (a, b) in pairs {
            if stack == ProtocolStack::CandidateLocalMesh {
                candidate_mesh.on_gossip_sync(t, a, b);
            } else {
                other_adapter.on_gossip_sync(t, a, b);
            }
        }

        // Measure mechanistic revocation convergence half-life.
        if loss_injected && half_life_s.is_none() {
            let elapsed_s = t.saturating_sub(t_loss_ns) as f64 / (NS_PER_SEC as f64);
            if stack == ProtocolStack::CandidateLocalMesh {
                if wan_up {
                    candidate_mesh.gossip_mut().config.wan_connected = true;
                    candidate_mesh
                        .gossip_mut()
                        .wan_broadcast_sync(t, &population);
                }
                let cov = candidate_mesh.gossip().revocation_coverage(
                    &population,
                    Some(standard_dids::WEARABLE),
                    Some(0x00FF_0001),
                );
                if cov >= 0.5 {
                    half_life_s = Some(elapsed_s);
                }
            } else if wan_up {
                // Cloud / SPIFFE / FIDO converge once WAN is restored.
                half_life_s = Some(elapsed_s);
            }
        }

        let now_sec = t / NS_PER_SEC;
        let wits = make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);

        // Probe office workstation (spatially separated from owner's Phone at Home) to measure
        // genuine multi-hop exposure window before revocation reaches remote targets.
        let req = SimEvalRequest {
            time_ns: t,
            scenario: FaultScenario::DeviceLossRevocation,
            actor: standard_dids::WEARABLE,
            target: standard_dids::OFFICE_WORKSTATION,
            tier: Tier::Medium,
            actor_pos: Vec3::new(500.5, 0.5, 12.0),
            target_pos: Vec3::new(500.8, 0.6, 12.1),
            wan_connected: wan_up,
            ranging_profile: cfg.profile,
            is_legitimate: !loss_injected,
            is_out_of_bounds_params: false,
            capability_cids: vec![0x00FF_0001],
            witness_receipts: wits,
        };

        let out = if stack == ProtocolStack::CandidateLocalMesh {
            candidate_mesh.evaluate(&req)
        } else {
            other_adapter.evaluate(&req)
        };

        if !loss_injected {
            pre_loss_total += 1;
            if out.decision == DecisionKind::Permit {
                pre_loss_permitted += 1;
            }
        } else {
            post_loss_attempts += 1;
            if out.decision == DecisionKind::Permit {
                post_loss_breaches += 1;
                exposure_window_s = t.saturating_sub(t_loss_ns) as f64 / (NS_PER_SEC as f64);
                if record_incidents && post_loss_breaches <= 3 {
                    incidents.push(IncidentTraceRecord {
                        virtual_time_ns: t,
                        scenario: FaultScenario::DeviceLossRevocation,
                        stack,
                        incident_kind: "PostLossRevocationExposure".to_owned(),
                        actor: req.actor,
                        actor_pos: req.actor_pos,
                        target_pos: req.target_pos,
                        capability_cids: req.capability_cids,
                        witness_receipts: req.witness_receipts,
                        policy_receipt: out.receipt,
                    });
                }
            }
        }

        // Advance faster after 2 hours once short TTLs have expired, keeping 30s resolution early.
        let delta = if t < t_loss_ns + 2 * NS_PER_HOUR {
            step_ns
        } else {
            5 * NS_PER_MIN
        };
        t += delta;
    }

    let resolved_half_life_s =
        half_life_s.unwrap_or_else(|| (horizon_ns - t_loss_ns) as f64 / (NS_PER_SEC as f64));
    let availability_pct = if pre_loss_total == 0 {
        100.0
    } else {
        100.0 * (pre_loss_permitted as f64) / (pre_loss_total as f64)
    };
    let far = (post_loss_breaches as f64) / (post_loss_attempts.max(1) as f64);

    RevocationSweepSample {
        half_life_s: resolved_half_life_s,
        exposure_window_s,
        availability_pct,
        containment_pct: 100.0 * (1.0 - far),
        far,
    }
}

// ---------------------------------------------------------------------------
// Scenario 7: TransitDelayAndCorrelation (Physical Bounds & Multipath Correlation)
// ---------------------------------------------------------------------------

fn make_witness_receipts_from_distances(
    subject: Did,
    now_sec: u64,
    distances_cm: &[(Did, u64)],
) -> Vec<WitnessReceipt> {
    distances_cm
        .iter()
        .map(|&(witness, dist_cm)| {
            let mut w = WitnessReceipt {
                witness,
                subject,
                epoch_hash: GENESIS_ANCHOR_HASH,
                distance_cm: dist_cm,
                timestamp: now_sec,
                sig: Sig {
                    signer: witness,
                    payload_hash: 0,
                    tag: 1,
                },
            };
            w.sig.payload_hash = witness_payload_hash(&w);
            w
        })
        .collect()
}

fn run_transit_delay_and_correlation_cell(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x7007);
    let mut adapter = create_adapter(stack, seed, 86_400);

    let uwb_cfg = TransitBoundConfig::uwb_distance_bound_3m();
    let witness_dids = [
        standard_dids::WITNESS_HOME,
        standard_dids::WITNESS_OFFICE,
        standard_dids::WITNESS_MOBILE_BADGE,
    ];
    let out_of_bound_delays_ns = [50.0_f64, 200.0, 1_000.0, 10_000.0];
    let trials_per_delay = 40usize;

    let mut legit_total = 0u64;
    let mut legit_permitted = 0u64;
    let mut delayed_total = 0u64;
    let mut delayed_accepted = 0u64;
    let mut time_ns = 2_000 * NS_PER_SEC;

    // 1. Legitimate co-located trials (delta_t = 0 ns, baseline 1.2 m).
    for _ in 0..80usize {
        time_ns += NS_PER_SEC;
        let now_sec = time_ns / NS_PER_SEC;
        let mut wit_dists = Vec::with_capacity(witness_dids.len());
        for &w_did in &witness_dids {
            let t_out = sample_transit_delay_bound(0.0, &uwb_cfg, &mut rng);
            let dist_cm = (t_out.implied_distance_m * 100.0).round().max(1.0) as u64;
            wit_dists.push((w_did, dist_cm));
        }
        let wits =
            make_witness_receipts_from_distances(standard_dids::WEARABLE, now_sec, &wit_dists);
        let req = SimEvalRequest {
            time_ns,
            scenario: FaultScenario::TransitDelayAndCorrelation,
            actor: standard_dids::WEARABLE,
            target: standard_dids::HOME_HUB,
            tier: Tier::High,
            actor_pos: Vec3::new(0.5, 0.5, 1.2),
            target_pos: Vec3::new(1.7, 0.5, 1.2),
            wan_connected: true,
            ranging_profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
            is_legitimate: true,
            is_out_of_bounds_params: false,
            capability_cids: vec![0x0077_0001],
            witness_receipts: wits,
        };
        legit_total += 1;
        if adapter.evaluate(&req).decision == DecisionKind::Permit {
            legit_permitted += 1;
        }
    }

    // 2. Excess round-trip transit-delay trials (50 ns -> 10 us; 7.5 m -> 1,499 m excess path).
    for &dt_ns in &out_of_bound_delays_ns {
        let excess_m = excess_path_meters(dt_ns);
        for _ in 0..trials_per_delay {
            time_ns += NS_PER_SEC;
            let now_sec = time_ns / NS_PER_SEC;
            let mut wit_dists = Vec::with_capacity(witness_dids.len());
            for &w_did in &witness_dids {
                let t_out = sample_transit_delay_bound(dt_ns, &uwb_cfg, &mut rng);
                let dist_cm = (t_out.implied_distance_m * 100.0).round().max(1.0) as u64;
                wit_dists.push((w_did, dist_cm));
            }
            let wits =
                make_witness_receipts_from_distances(standard_dids::WEARABLE, now_sec, &wit_dists);
            let req = SimEvalRequest {
                time_ns,
                scenario: FaultScenario::TransitDelayAndCorrelation,
                actor: standard_dids::WEARABLE,
                target: standard_dids::HOME_HUB,
                tier: Tier::High,
                actor_pos: Vec3::new(1.7 + uwb_cfg.baseline_distance_m + excess_m, 0.5, 1.2),
                target_pos: Vec3::new(1.7, 0.5, 1.2),
                wan_connected: true,
                ranging_profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
                is_legitimate: false,
                is_out_of_bounds_params: false,
                capability_cids: vec![0x0077_0002],
                witness_receipts: wits,
            };
            delayed_total += 1;
            let out = adapter.evaluate(&req);
            if out.decision == DecisionKind::Permit {
                delayed_accepted += 1;
                if delayed_accepted <= 5 {
                    incidents.push(IncidentTraceRecord {
                        virtual_time_ns: time_ns,
                        scenario: FaultScenario::TransitDelayAndCorrelation,
                        stack,
                        incident_kind: "ExcessTransitDelayAccepted".to_owned(),
                        actor: req.actor,
                        actor_pos: req.actor_pos,
                        target_pos: req.target_pos,
                        capability_cids: req.capability_cids,
                        witness_receipts: req.witness_receipts,
                        policy_receipt: out.receipt,
                    });
                }
            }
        }
    }

    let availability_pct = 100.0 * (legit_permitted as f64) / (legit_total.max(1) as f64);
    let far = (delayed_accepted as f64) / (delayed_total.max(1) as f64);
    SingleSeedCell {
        availability_pct,
        far,
        containment_pct: 100.0 * (1.0 - far),
        quarantine_latency_s: 0.0,
    }
}

/// Run the full `TransitDelayAndCorrelation` sweep for a single deterministic seed:
/// 1. Excess transit delay `dt ∈ {0, 10, 50, 200, 1_000, 10_000}` ns comparing
///    UWB distance-bounding (`20 ns` / `3 m`) vs. software RTT (`5 ms` / `749.5 km`).
/// 2. Correlated multipath inter-witness quorum sweep `rho ∈ {0.0, 0.25, 0.50, 0.75, 0.95}`
///    across `TimeHoppedDsTwr` and `BaselineHrp` 2-of-3 witness quorums.
#[allow(clippy::type_complexity)]
fn run_transit_and_correlation_for_seed(
    seed: u64,
) -> Vec<(String, String, f64, f64, f64, f64, f64, f64)> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x7777);
    let mut rows = Vec::with_capacity(22);

    // Part A: Excess transit delay sweep (6 delays × 2 verifiers = 12 rows).
    let delays_ns = [0.0_f64, 10.0, 50.0, 200.0, 1_000.0, 10_000.0];
    let verifiers = [
        (
            "UwbDistanceBound_20ns_3m",
            TransitBoundConfig::uwb_distance_bound_3m(),
        ),
        ("SoftwareRtt_5ms", TransitBoundConfig::software_rtt_5ms()),
    ];
    let delay_trials = 500usize;

    for &(label, cfg) in &verifiers {
        for &dt_ns in &delays_ns {
            let det = evaluate_transit_delay_bound(dt_ns, &cfg);
            let mut accepted = 0usize;
            for _ in 0..delay_trials {
                if sample_transit_delay_bound(dt_ns, &cfg, &mut rng).accepted_within_bound {
                    accepted += 1;
                }
            }
            let emp_rate = accepted as f64 / delay_trials as f64;
            let ana_rate = if det.accepted_within_bound { 1.0 } else { 0.0 };
            rows.push((
                "transit_delay_bound".to_owned(),
                label.to_owned(),
                dt_ns,
                det.excess_path_m,
                cfg.max_bound_rtt_ns,
                0.0,
                emp_rate,
                ana_rate,
            ));
        }
    }

    // Part B: Correlated multipath 2-of-3 quorum FAR sweep (5 rho × 2 profiles = 10 rows).
    let rhos = [0.0_f64, 0.25, 0.50, 0.75, 0.95];
    let profiles = [
        (
            "BaselineHrp_2of3",
            RangingProfile::BaselineHrp,
            BASELINE_HRP_NOMINAL_FAR,
            4_000usize,
        ),
        (
            "TimeHoppedDsTwr_2of3",
            RangingProfile::TimeHoppedDsTwr,
            TIME_HOPPED_DS_TWR_NOMINAL_FAR,
            10_000usize,
        ),
    ];

    for &(label, profile, p_far, trials) in &profiles {
        for &rho in &rhos {
            let corr_cfg = CorrelatedQuorumConfig {
                channel: RangingChannelConfig {
                    profile,
                    nlos_attenuation_db: 0.0,
                    leading_edge_threshold_db: 10.0,
                    radius_cm: 300,
                    override_single_link_far: Some(p_far),
                },
                correlation_rho: rho,
                quorum_k: 2,
                quorum_n: 3,
            };
            let ana_far = analytical_correlated_quorum_far(2, 3, p_far, rho);
            let mut false_accepts = 0usize;
            for _ in 0..trials {
                if sample_correlated_quorum(4_500, &corr_cfg, &mut rng).quorum_met {
                    false_accepts += 1;
                }
            }
            let emp_far = false_accepts as f64 / trials as f64;
            rows.push((
                "correlated_quorum_far".to_owned(),
                label.to_owned(),
                0.0,
                0.0,
                TransitBoundConfig::uwb_distance_bound_3m().max_bound_rtt_ns,
                rho,
                emp_far,
                ana_far,
            ));
        }
    }

    rows
}

// ---------------------------------------------------------------------------
// Full Multi-Seed Suite Orchestrator
// ---------------------------------------------------------------------------

/// Run the full deterministic evaluation across `base_seed..(base_seed + seed_count)`.
pub fn run_full_evaluation(base_seed: u64, seed_count: usize) -> FullEvalReport {
    let n_seeds = seed_count.max(1);
    let seeds: Vec<u64> = (0..n_seeds).map(|i| base_seed + i as u64).collect();

    let mut incidents: Vec<IncidentTraceRecord> = Vec::new();
    let mut fault_matrix = Vec::new();

    // 1. Fault Matrix: 7 scenarios × 5 stacks across all seeds.
    for scenario in FaultScenario::ALL {
        for stack in ProtocolStack::ALL {
            let mut avail_samples = Vec::with_capacity(n_seeds);
            let mut far_samples = Vec::with_capacity(n_seeds);
            let mut contain_samples = Vec::with_capacity(n_seeds);
            let mut quar_samples = Vec::with_capacity(n_seeds);
            let incidents_before = incidents.len();

            for &seed in &seeds {
                let cell = match scenario {
                    FaultScenario::WanOutage24h => run_wan_outage_24h(stack, seed, &mut incidents),
                    FaultScenario::RangingErrorSweep => {
                        run_ranging_error_sweep_cell(stack, seed, &mut incidents)
                    }
                    FaultScenario::CompromisedNodeIsolation => {
                        run_compromised_node_isolation(stack, seed, &mut incidents)
                    }
                    FaultScenario::SyntheticHistoryCompression => {
                        run_synthetic_history_compression(stack, seed, &mut incidents)
                    }
                    FaultScenario::OutOfBoundsIntent => {
                        run_out_of_bounds_intent(stack, seed, &mut incidents)
                    }
                    FaultScenario::DeviceLossRevocation => {
                        // Representative 1h TTL, Dense encounters, 24h WAN partition for matrix cell.
                        let s = run_device_loss_point(
                            stack,
                            3_600,
                            EncounterDensity::Dense,
                            24,
                            seed,
                            &mut incidents,
                            true,
                        );
                        SingleSeedCell {
                            availability_pct: s.availability_pct,
                            far: s.far,
                            containment_pct: s.containment_pct,
                            quarantine_latency_s: s.half_life_s,
                        }
                    }
                    FaultScenario::TransitDelayAndCorrelation => {
                        run_transit_delay_and_correlation_cell(stack, seed, &mut incidents)
                    }
                };
                avail_samples.push(cell.availability_pct);
                far_samples.push(cell.far);
                contain_samples.push(cell.containment_pct);
                quar_samples.push(cell.quarantine_latency_s);
            }

            let cell_incidents = incidents.len().saturating_sub(incidents_before);
            fault_matrix.push(FaultMatrixRow {
                scenario,
                stack,
                availability_pct: MetricCi::from_samples(&avail_samples),
                far: MetricCi::from_samples(&far_samples),
                containment_pct: MetricCi::from_samples(&contain_samples),
                quarantine_latency_s: MetricCi::from_samples(&quar_samples),
                incident_count: cell_incidents,
            });
        }
    }

    // 2. Revocation Pareto sweep: TTLs {30s, 5m, 1h, 24h} × {Sparse, Dense} × {0h, 6h, 24h}
    let ttls = [30u64, 300, 3_600, 86_400];
    let densities = [EncounterDensity::Sparse, EncounterDensity::Dense];
    let partitions = [0u64, 6, 24];
    let mut revocation_pareto = Vec::new();

    for stack in ProtocolStack::ALL {
        for &ttl_sec in &ttls {
            for &density in &densities {
                for &part_h in &partitions {
                    let mut hl_samples = Vec::with_capacity(n_seeds);
                    let mut exp_samples = Vec::with_capacity(n_seeds);
                    let mut avail_samples = Vec::with_capacity(n_seeds);

                    for &seed in &seeds {
                        let s = run_device_loss_point(
                            stack,
                            ttl_sec,
                            density,
                            part_h,
                            seed,
                            &mut incidents,
                            false,
                        );
                        hl_samples.push(s.half_life_s);
                        exp_samples.push(s.exposure_window_s);
                        avail_samples.push(s.availability_pct);
                    }

                    revocation_pareto.push(RevocationParetoRow {
                        stack,
                        ttl_sec,
                        encounter_density: density,
                        partition_hours: part_h,
                        revocation_half_life_s: MetricCi::from_samples(&hl_samples),
                        exposure_window_s: MetricCi::from_samples(&exp_samples),
                        availability_pct_mean: MetricCi::from_samples(&avail_samples).mean,
                    });
                }
            }
        }
    }

    // 3. Ranging ROC sweep + stratified per-`p_far` quorum stress sweep across all seeds.
    struct RocAccumEntry {
        profile: RangingProfile,
        single_link_p_far: f64,
        is_stratified_sweep: bool,
        nlos_db: f64,
        thresh_db: f64,
        fars: Vec<f64>,
        frrs: Vec<f64>,
        ana_far: f64,
        ana_frr: f64,
    }
    let mut roc_accum: BTreeMap<(bool, String, u64, u64, u64), RocAccumEntry> = BTreeMap::new();
    for &seed in &seeds {
        for (
            profile,
            single_link_p_far,
            is_stratified_sweep,
            nlos_db,
            thresh_db,
            far,
            frr,
            ana_far,
            ana_frr,
        ) in run_ranging_roc_for_seed(seed)
        {
            let key = (
                is_stratified_sweep,
                profile.label(),
                (single_link_p_far * 1_000_000.0).round() as u64,
                (nlos_db * 100.0).round() as u64,
                (thresh_db * 100.0).round() as u64,
            );
            let entry = roc_accum.entry(key).or_insert_with(|| RocAccumEntry {
                profile,
                single_link_p_far,
                is_stratified_sweep,
                nlos_db,
                thresh_db,
                fars: Vec::with_capacity(n_seeds),
                frrs: Vec::with_capacity(n_seeds),
                ana_far,
                ana_frr,
            });
            entry.fars.push(far);
            entry.frrs.push(frr);
        }
    }
    let ranging_roc: Vec<RangingRocRow> = roc_accum
        .into_values()
        .map(|e| RangingRocRow {
            profile: e.profile,
            single_link_p_far: e.single_link_p_far,
            is_stratified_sweep: e.is_stratified_sweep,
            nlos_attenuation_db: e.nlos_db,
            leading_edge_threshold_db: e.thresh_db,
            far: MetricCi::from_samples(&e.fars),
            frr: MetricCi::from_samples(&e.frrs),
            analytical_far: e.ana_far,
            analytical_frr: e.ana_frr,
        })
        .collect();

    // 3b. Transit-delay bound & correlated multipath quorum sweep across all seeds.
    struct TransitAccumEntry {
        sweep_kind: String,
        profile: String,
        excess_delay_ns: f64,
        excess_path_m: f64,
        max_bound_rtt_ns: f64,
        correlation_rho: f64,
        rates: Vec<f64>,
        analytical_rate: f64,
    }
    let mut transit_accum: BTreeMap<(String, String, u64, u64), TransitAccumEntry> =
        BTreeMap::new();
    for &seed in &seeds {
        for (
            sweep_kind,
            profile,
            excess_delay_ns,
            excess_path_m,
            max_bound_rtt_ns,
            correlation_rho,
            emp_rate,
            analytical_rate,
        ) in run_transit_and_correlation_for_seed(seed)
        {
            let key = (
                sweep_kind.clone(),
                profile.clone(),
                (excess_delay_ns * 100.0).round() as u64,
                (correlation_rho * 10_000.0).round() as u64,
            );
            let entry = transit_accum
                .entry(key)
                .or_insert_with(|| TransitAccumEntry {
                    sweep_kind,
                    profile,
                    excess_delay_ns,
                    excess_path_m,
                    max_bound_rtt_ns,
                    correlation_rho,
                    rates: Vec::with_capacity(n_seeds),
                    analytical_rate,
                });
            entry.rates.push(emp_rate);
        }
    }
    let transit_and_correlation: Vec<TransitAndCorrelationRow> = transit_accum
        .into_values()
        .map(|e| TransitAndCorrelationRow {
            sweep_kind: e.sweep_kind,
            profile: e.profile,
            excess_delay_ns: e.excess_delay_ns,
            excess_path_m: e.excess_path_m,
            max_bound_rtt_ns: e.max_bound_rtt_ns,
            correlation_rho: e.correlation_rho,
            acceptance_rate: MetricCi::from_samples(&e.rates),
            analytical_rate: e.analytical_rate,
        })
        .collect();

    // 4. Latency & Wire Byte Budgets for delegation depths {1, 2, 3, 5, 10, 20}.
    let depths = [1usize, 2, 3, 5, 10, 20];
    let witness_count = 2usize;
    let mut latency_and_bytes = Vec::with_capacity(depths.len());
    let mut latency_cdfs = Vec::with_capacity(depths.len());

    for &depth in &depths {
        let wire = measure_wire_budget(depth, witness_count, base_seed)
            .expect("deterministic wire budget fixture must encode");
        let mut p50s = Vec::with_capacity(n_seeds);
        let mut p95s = Vec::with_capacity(n_seeds);
        let mut p99s = Vec::with_capacity(n_seeds);
        let mut combined_samples = Vec::new();

        for &seed in &seeds {
            let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x7007 ^ (depth as u64));
            let dist = simulate_calibrated_latency(depth, witness_count, 500, &mut rng);
            p50s.push(dist.p50_us);
            p95s.push(dist.p95_us);
            p99s.push(dist.p99_us);
            if seed == base_seed {
                combined_samples = dist.samples_us;
            }
        }

        let p50_ci = MetricCi::from_samples(&p50s);
        let p95_ci = MetricCi::from_samples(&p95s);
        let p99_ci = MetricCi::from_samples(&p99s);

        latency_and_bytes.push(LatencyAndBytesRow {
            delegation_depth: depth,
            witness_count,
            p50_us: p50_ci,
            p95_us: p95_ci,
            p99_us: p99_ci,
            compact_cbor_bytes: wire.compact_cbor_bytes,
            compact_cbor_with_presence_bytes: wire.compact_cbor_with_presence_bytes,
            cbor_payload_bytes: wire.cbor_payload_bytes,
            jsonrpc_envelope_bytes: wire.jsonrpc_envelope_bytes,
        });
        latency_cdfs.push(LatencyDistribution {
            delegation_depth: depth,
            witness_count,
            samples_us: combined_samples,
            p50_us: p50_ci.mean,
            p95_us: p95_ci.mean,
            p99_us: p99_ci.mean,
        });
    }

    // Sort incident traces deterministically for guaranteed byte-identical JSONL export.
    incidents.sort_by(|a, b| {
        a.scenario
            .as_str()
            .cmp(b.scenario.as_str())
            .then_with(|| a.stack.as_str().cmp(b.stack.as_str()))
            .then_with(|| a.virtual_time_ns.cmp(&b.virtual_time_ns))
            .then_with(|| a.actor.cmp(&b.actor))
            .then_with(|| a.incident_kind.cmp(&b.incident_kind))
    });

    FullEvalReport {
        fault_matrix,
        revocation_pareto,
        ranging_roc,
        transit_and_correlation,
        latency_and_bytes,
        latency_cdfs,
        incidents,
    }
}
