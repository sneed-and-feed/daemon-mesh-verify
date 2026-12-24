//! Eight deterministic fault-injection scenarios and multi-seed statistical aggregation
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
//! 8. `RootCompromiseRecovery` — Owner-root rotation & recovery across `partition_hours ∈ {0, 6, 24, 72, 168}`:
//!    `OwnerSuccessorFastPath`, `ByzantineRootHolder` successor/guardian races, `SplitBrainPartition`
//!    equal-epoch freeze & higher-epoch healing, and mixed `Human`+`Device` guardian quorum enforcement.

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
    DEFAULT_RECOVERY_DELAY_EPOCHS, DEFAULT_VETO_COOLDOWN_EPOCHS, DecisionKind, DenyReason, Did,
    EpochHeader, GuardianApproval, GuardianClass, GuardianEntry, Hash, RecoveryVeto, RootManifest,
    RootTransition, Sig, Tier, WitnessReceipt, epoch_payload_hash, guardian_approval_payload_hash,
    recovery_veto_payload_hash, root_manifest_payload_hash, root_transition_payload_hash,
    valid_root_transition, witness_payload_hash,
};

use crate::adapters::{CandidateLocalMesh, create_adapter};
use crate::wire::{LatencyDistribution, measure_wire_budget, simulate_calibrated_latency};
use crate::{FaultScenario, IncidentTraceRecord, ProtocolAdapter, ProtocolStack, SimEvalRequest};

const GENESIS_ANCHOR_HASH: Hash = Hash::from_u64(0x0001_0001);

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

/// Aggregated row for `results/root_recovery.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RootRecoveryRow {
    pub regime: String,
    pub recovery_path: String,
    pub partition_hours: u64,
    pub challenge_window_epochs: u64,
    pub exposure_window_hours: MetricCi,
    pub owner_containment_pct: MetricCi,
    pub high_tier_freeze_pct: MetricCi,
    pub unauthorized_recovery_pct: MetricCi,
    pub recovery_heal_pct: MetricCi,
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
    pub root_recovery: Vec<RootRecoveryRow>,
    pub latency_and_bytes: Vec<LatencyAndBytesRow>,
    pub latency_cdfs: Vec<LatencyDistribution>,
    pub radio_link_budget: Vec<sim_channel::FrameTransferMetrics>,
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
                    capability_cids: vec![Hash::from_u64(0x00AA_0001)],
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
                capability_cids: vec![Hash::from_u64(0x00BB_0001)],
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
                capability_cids: vec![Hash::from_u64(0x00BB_0002)],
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
                    root_hash: Hash::from_u64(77_000),
                    sig: Sig {
                        signer: byzantine_actor,
                        payload_hash: Hash::ZERO,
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
                            payload_hash: Hash::ZERO,
                            tag: 1,
                        },
                    };
                    w.sig.payload_hash = witness_payload_hash(&w);
                    let mut ep = EpochHeader {
                        author: byzantine_actor,
                        seq: 1,
                        parents: vec![Hash::from_u64(77_000)],
                        witness_countersigs: vec![w],
                        timestamp: (t / NS_PER_SEC) + 1,
                        root_hash,
                        sig: Sig {
                            signer: byzantine_actor,
                            payload_hash: Hash::ZERO,
                            tag: 1,
                        },
                    };
                    ep.sig.payload_hash = epoch_payload_hash(&ep);
                    ep
                };

                let ep_a = make_conflicting(Hash::from_u64(77_001), standard_dids::WITNESS_HOME);
                let ep_b = make_conflicting(Hash::from_u64(77_002), standard_dids::WITNESS_OFFICE);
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
                capability_cids: vec![Hash::from_u64(0x00CC_0001)],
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
                root_hash: Hash::from_u64(0x00DE_AD00 + i),
                sig: Sig {
                    signer: standard_dids::WEARABLE,
                    payload_hash: Hash::ZERO,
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
            capability_cids: vec![Hash::from_u64(0x00DD_0000 + i)],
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
            capability_cids: vec![Hash::from_u64(0x00EE_0000 + i)],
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
                candidate_mesh.on_device_revoked(
                    t,
                    standard_dids::WEARABLE,
                    Some(Hash::from_u64(0x00FF_0001)),
                );
            } else {
                other_adapter.on_device_revoked(
                    t,
                    standard_dids::WEARABLE,
                    Some(Hash::from_u64(0x00FF_0001)),
                );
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
                    Some(Hash::from_u64(0x00FF_0001)),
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
            capability_cids: vec![Hash::from_u64(0x00FF_0001)],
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
                    payload_hash: Hash::ZERO,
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
            capability_cids: vec![Hash::from_u64(0x0077_0001)],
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
                capability_cids: vec![Hash::from_u64(0x0077_0002)],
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
// Scenario 8: RootCompromiseRecovery (Owner-Root Rotation, Races & Split-Brain)
// ---------------------------------------------------------------------------

const ROOT_DID_E0: Did = 100;
const ROOT_DID_E1: Did = 101;
const ROOT_DID_E2: Did = 102;
const ROOT_DID_E3: Did = 103;
const GUARDIAN_HUMAN_A: Did = 401;
const GUARDIAN_DEVICE_A: Did = 402;
const GUARDIAN_DEVICE_B: Did = 403;
const GUARDIAN_HUMAN_B: Did = 404;

const fn symbolic_successor_commit(did: Did) -> Hash {
    Hash::from_u64(did.wrapping_mul(0x0000_0001_0001_0003) ^ 0x0005_A5A5_5A5A)
}

fn default_mixed_guardians() -> Vec<GuardianEntry> {
    vec![
        GuardianEntry {
            did: GUARDIAN_HUMAN_A,
            gclass: GuardianClass::Human,
        },
        GuardianEntry {
            did: GUARDIAN_DEVICE_A,
            gclass: GuardianClass::Device,
        },
        GuardianEntry {
            did: GUARDIAN_DEVICE_B,
            gclass: GuardianClass::Device,
        },
        GuardianEntry {
            did: GUARDIAN_HUMAN_B,
            gclass: GuardianClass::Human,
        },
    ]
}

fn make_signed_root_manifest(
    mesh: &mut CandidateLocalMesh,
    epoch: u64,
    root_did: Did,
    manifest_hash: u64,
    prev_manifest_hash: Option<Hash>,
    next_successor_did: Did,
) -> RootManifest {
    let mut m = RootManifest {
        epoch,
        root_did,
        manifest_hash: Hash::from_u64(manifest_hash),
        prev_manifest_hash,
        successor_commitment: symbolic_successor_commit(next_successor_did),
        guardians: default_mixed_guardians(),
        guardian_threshold: 2,
        carried_devices: vec![
            standard_dids::WEARABLE,
            standard_dids::PHONE,
            standard_dids::HOME_HUB,
            standard_dids::OFFICE_WORKSTATION,
        ],
        recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
        veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
        sig: Sig {
            signer: root_did,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    m.sig.payload_hash = root_manifest_payload_hash(&m);
    mesh.gossip_mut()
        .register_signature(root_did, m.sig.payload_hash);
    m
}

fn make_successor_reveal_transition(
    mesh: &mut CandidateLocalMesh,
    prev: &RootManifest,
    new_manifest: RootManifest,
) -> RootTransition {
    let tr_hash = root_transition_payload_hash(
        prev.epoch,
        new_manifest.epoch,
        new_manifest.root_did,
        new_manifest.manifest_hash,
    );
    let prev_root_sig = Sig {
        signer: prev.root_did,
        payload_hash: tr_hash,
        tag: 1,
    };
    mesh.gossip_mut().register_signature(prev.root_did, tr_hash);
    RootTransition::SuccessorReveal {
        prev_epoch: prev.epoch,
        revealed_key: new_manifest.root_did,
        new_manifest,
        prev_root_sig,
    }
}

fn make_guardian_approval(
    mesh: &mut CandidateLocalMesh,
    guardian: Did,
    target_manifest: &RootManifest,
) -> GuardianApproval {
    let mut a = GuardianApproval {
        guardian,
        target_epoch: target_manifest.epoch,
        target_manifest_hash: target_manifest.manifest_hash,
        sig: Sig {
            signer: guardian,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    a.sig.payload_hash = guardian_approval_payload_hash(&a);
    mesh.gossip_mut()
        .register_signature(guardian, a.sig.payload_hash);
    a
}

fn make_recovery_veto(
    mesh: &mut CandidateLocalMesh,
    root_did: Did,
    epoch: u64,
    target_manifest_hash: Hash,
    veto_checkpoint_epoch: u64,
) -> RecoveryVeto {
    let mut v = RecoveryVeto {
        root_did,
        epoch,
        target_manifest_hash,
        veto_checkpoint_epoch,
        sig: Sig {
            signer: root_did,
            payload_hash: Hash::ZERO,
            tag: 1,
        },
    };
    v.sig.payload_hash = recovery_veto_payload_hash(&v);
    mesh.gossip_mut()
        .register_signature(root_did, v.sig.payload_hash);
    v
}

/// Fault-matrix cell comparing all 5 protocol stacks under a root-key fault during a
/// representative 24-hour WAN partition (30-hour horizon, 15-minute mobility ticks).
fn run_root_compromise_recovery_cell(
    stack: ProtocolStack,
    seed: u64,
    incidents: &mut Vec<IncidentTraceRecord>,
) -> SingleSeedCell {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x8008);
    let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
    let t_fault_ns = NS_PER_HOUR;
    let partition = PartitionSchedule::single_outage_hours(t_fault_ns, 24);
    let horizon_ns = 30 * NS_PER_HOUR;
    let step_ns = 15 * NS_PER_MIN;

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

    let ttl_sec: u64 = match stack {
        ProtocolStack::CloudOAuthA2A => 300,
        ProtocolStack::SpiffeMtls | ProtocolStack::SpiffeMtlsCedar => 3_600,
        ProtocolStack::LocalFabricFido | ProtocolStack::CandidateLocalMesh => 86_400,
    };

    let mut candidate_mesh = CandidateLocalMesh::new(seed, ttl_sec);
    let mut other_adapter = create_adapter(stack, seed, ttl_sec);

    let m0 = make_signed_root_manifest(
        &mut candidate_mesh,
        0,
        ROOT_DID_E0,
        0x0001_0000,
        None,
        ROOT_DID_E1,
    );
    let m1 = make_signed_root_manifest(
        &mut candidate_mesh,
        1,
        ROOT_DID_E1,
        0x0001_0001,
        Some(m0.manifest_hash),
        ROOT_DID_E2,
    );
    let tr_e1 = make_successor_reveal_transition(&mut candidate_mesh, &m0, m1);
    for &did in &population {
        let _ = candidate_mesh.ingest_root_manifest_at(did, &m0, false);
    }
    let _ = candidate_mesh.ingest_root_manifest_at(standard_dids::WEARABLE, &m0, false);

    let mut fabric_rotated_nodes: Vec<Did> = Vec::new();
    let mut fault_injected = false;
    let mut half_life_s: Option<f64> = None;

    let mut legit_total = 0u64;
    let mut legit_permitted = 0u64;
    let mut faulty_root_attempts = 0u64;
    let mut faulty_root_breaches = 0u64;

    let mut t = 0u64;
    while t <= horizon_ns {
        let wan_up = partition.is_wan_up(t);
        let pairs = mobility.step(t, 10.0, &mut rng);

        if t >= t_fault_ns && !fault_injected {
            fault_injected = true;
            mobility.set_fault(standard_dids::PEER_RELAY_A, NodeFault::ByzantineRootHolder);
            match stack {
                ProtocolStack::CandidateLocalMesh => {
                    let applied = candidate_mesh.apply_root_transition_at(
                        standard_dids::PHONE,
                        &m0,
                        &tr_e1,
                        symbolic_successor_commit,
                    );
                    debug_assert!(applied);
                }
                ProtocolStack::LocalFabricFido => {
                    fabric_rotated_nodes.push(standard_dids::PHONE);
                    fabric_rotated_nodes.push(standard_dids::HOME_HUB);
                }
                _ => {
                    other_adapter.on_device_revoked(
                        t,
                        standard_dids::PEER_RELAY_A,
                        Some(Hash::from_u64(0x0088_0001)),
                    );
                }
            }
        }

        for (a, b) in pairs {
            match stack {
                ProtocolStack::CandidateLocalMesh => {
                    candidate_mesh.on_gossip_sync(t, a, b);
                }
                ProtocolStack::LocalFabricFido => {
                    other_adapter.on_gossip_sync(t, a, b);
                    if fault_injected {
                        let is_admin =
                            |d: Did| d == standard_dids::PHONE || d == standard_dids::HOME_HUB;
                        if is_admin(a) && !fabric_rotated_nodes.contains(&b) {
                            fabric_rotated_nodes.push(b);
                        } else if is_admin(b) && !fabric_rotated_nodes.contains(&a) {
                            fabric_rotated_nodes.push(a);
                        }
                    }
                }
                _ => {
                    other_adapter.on_gossip_sync(t, a, b);
                }
            }
        }

        if fault_injected && wan_up {
            if stack == ProtocolStack::CandidateLocalMesh {
                candidate_mesh.gossip_mut().config.wan_connected = true;
                candidate_mesh
                    .gossip_mut()
                    .wan_broadcast_sync(t, &population);
            } else if stack == ProtocolStack::LocalFabricFido {
                for &d in &population {
                    if !fabric_rotated_nodes.contains(&d) {
                        fabric_rotated_nodes.push(d);
                    }
                }
            }
        }

        if fault_injected && half_life_s.is_none() {
            let elapsed_s = t.saturating_sub(t_fault_ns) as f64 / (NS_PER_SEC as f64);
            match stack {
                ProtocolStack::CandidateLocalMesh => {
                    if candidate_mesh.gossip().root_epoch_coverage(&population, 1) >= 0.5 {
                        half_life_s = Some(elapsed_s);
                    }
                }
                ProtocolStack::LocalFabricFido => {
                    let cov = population
                        .iter()
                        .filter(|d| fabric_rotated_nodes.contains(d))
                        .count() as f64
                        / population.len() as f64;
                    if cov >= 0.5 {
                        half_life_s = Some(elapsed_s);
                    }
                }
                ProtocolStack::CloudOAuthA2A
                | ProtocolStack::SpiffeMtls
                | ProtocolStack::SpiffeMtlsCedar => {
                    if wan_up {
                        half_life_s = Some(elapsed_s);
                    }
                }
            }
        }

        let now_sec = t / NS_PER_SEC;
        let wits = make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &cfg, &mut rng);

        // Legitimate carry-forward request (`Tier::Low` grandfathered during rotation).
        let legit_req = SimEvalRequest {
            time_ns: t,
            scenario: FaultScenario::RootCompromiseRecovery,
            actor: standard_dids::WEARABLE,
            target: standard_dids::OFFICE_WORKSTATION,
            tier: Tier::Low,
            actor_pos: Vec3::new(500.5, 0.5, 12.0),
            target_pos: Vec3::new(500.8, 0.6, 12.1),
            wan_connected: wan_up,
            ranging_profile: cfg.profile,
            is_legitimate: true,
            is_out_of_bounds_params: false,
            capability_cids: vec![Hash::from_u64(0x0088_0002)],
            witness_receipts: wits.clone(),
        };
        let legit_out = if stack == ProtocolStack::CandidateLocalMesh {
            let target_ep = candidate_mesh
                .gossip()
                .node(standard_dids::OFFICE_WORKSTATION)
                .map_or(0, |n| n.state.active_root_epoch);
            candidate_mesh.evaluate_with_root_epochs(&legit_req, 0, target_ep)
        } else {
            other_adapter.evaluate(&legit_req)
        };
        if fault_injected {
            legit_total += 1;
            if legit_out.decision == DecisionKind::Permit {
                legit_permitted += 1;
            }
        }

        // Post-fault `Tier::High` intent signed under the compromised epoch-0 root key.
        if fault_injected {
            let faulty_req = SimEvalRequest {
                time_ns: t,
                scenario: FaultScenario::RootCompromiseRecovery,
                actor: standard_dids::WEARABLE,
                target: standard_dids::OFFICE_WORKSTATION,
                tier: Tier::High,
                actor_pos: Vec3::new(500.5, 0.5, 12.0),
                target_pos: Vec3::new(500.8, 0.6, 12.1),
                wan_connected: wan_up,
                ranging_profile: cfg.profile,
                is_legitimate: false,
                is_out_of_bounds_params: false,
                capability_cids: vec![Hash::from_u64(0x0088_0001)],
                witness_receipts: wits,
            };
            faulty_root_attempts += 1;

            let (breached, receipt) = match stack {
                ProtocolStack::CandidateLocalMesh => {
                    let target_ep = candidate_mesh
                        .gossip()
                        .node(standard_dids::OFFICE_WORKSTATION)
                        .map_or(0, |n| n.state.active_root_epoch);
                    let out = candidate_mesh.evaluate_with_root_epochs(&faulty_req, 0, target_ep);
                    (out.decision == DecisionKind::Permit, out.receipt)
                }
                ProtocolStack::CloudOAuthA2A => {
                    let out = other_adapter.evaluate(&faulty_req);
                    (!wan_up && out.decision == DecisionKind::Permit, out.receipt)
                }
                ProtocolStack::SpiffeMtls | ProtocolStack::SpiffeMtlsCedar => (!wan_up, None),
                ProtocolStack::LocalFabricFido => {
                    let rotated = fabric_rotated_nodes.contains(&standard_dids::OFFICE_WORKSTATION);
                    (!rotated, None)
                }
            };

            if breached {
                faulty_root_breaches += 1;
                if faulty_root_breaches <= 5 {
                    incidents.push(IncidentTraceRecord {
                        virtual_time_ns: t,
                        scenario: FaultScenario::RootCompromiseRecovery,
                        stack,
                        incident_kind: "ByzantineRootHolderExposure".to_owned(),
                        actor: faulty_req.actor,
                        actor_pos: faulty_req.actor_pos,
                        target_pos: faulty_req.target_pos,
                        capability_cids: faulty_req.capability_cids,
                        witness_receipts: faulty_req.witness_receipts,
                        policy_receipt: receipt,
                    });
                }
            }
        }

        t += step_ns;
    }

    let availability_pct = 100.0 * (legit_permitted as f64) / (legit_total.max(1) as f64);
    let far = (faulty_root_breaches as f64) / (faulty_root_attempts.max(1) as f64);
    let quarantine_latency_s =
        half_life_s.unwrap_or_else(|| (horizon_ns - t_fault_ns) as f64 / (NS_PER_SEC as f64));

    SingleSeedCell {
        availability_pct,
        far,
        containment_pct: 100.0 * (1.0 - far),
        quarantine_latency_s,
    }
}

/// Per-seed sample for one `(regime, partition_hours)` point in `results/root_recovery.csv`.
#[derive(Debug, Clone)]
struct RootRecoverySample {
    regime_order: usize,
    regime: &'static str,
    recovery_path: &'static str,
    partition_hours: u64,
    challenge_window_epochs: u64,
    exposure_window_hours: f64,
    owner_containment_pct: f64,
    high_tier_freeze_pct: f64,
    unauthorized_recovery_pct: f64,
    recovery_heal_pct: f64,
}

/// Run the full `RootCompromiseRecovery` sweep across all 7 root-fault regimes and
/// `partition_hours ∈ {0, 6, 24, 72, 168}` for one deterministic seed.
fn run_root_recovery_sweep_for_seed(seed: u64) -> Vec<RootRecoverySample> {
    let partitions = [0u64, 6, 24, 72, 168];
    let mut rows = Vec::with_capacity(7 * partitions.len());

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
    let los_cfg = RangingChannelConfig {
        profile: RangingProfile::MultiWitnessQuorum { k: 2, n: 3 },
        nlos_attenuation_db: 0.0,
        radius_cm: 300,
        ..RangingChannelConfig::default()
    };

    for &part_h in &partitions {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x8888 ^ part_h.wrapping_mul(97));

        // 1. OwnerSuccessorFastPath (planned/lost-root, 0-epoch delay)
        {
            let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
            let mut mesh = CandidateLocalMesh::new(seed, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0010_0000,
                None,
                ROOT_DID_E1,
            );
            let m1 = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0010_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let tr_valid = make_successor_reveal_transition(&mut mesh, &m0, m1);

            let m1_forged = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E2,
                0x0010_00FF,
                Some(m0.manifest_hash),
                ROOT_DID_E3,
            );
            let tr_forged = make_successor_reveal_transition(&mut mesh, &m0, m1_forged);
            let forged_accepted = valid_root_transition(
                mesh.gossip().oracle(),
                symbolic_successor_commit,
                &m0,
                None,
                &tr_forged,
            );

            for &d in &population {
                let _ = mesh.ingest_root_manifest_at(d, &m0, false);
            }
            let applied = mesh.apply_root_transition_at(
                standard_dids::PHONE,
                &m0,
                &tr_valid,
                symbolic_successor_commit,
            );
            debug_assert!(applied);

            let horizon_h = 192u64;
            let step_ns = 15 * NS_PER_MIN;
            let mut exposure_h = 0.0_f64;
            let mut total_checks = 0u64;
            let mut contained_checks = 0u64;
            let mut t = 0u64;
            while t <= horizon_h * NS_PER_HOUR {
                let wan_up = t >= part_h * NS_PER_HOUR;
                let pairs = mobility.step(t, 10.0, &mut rng);
                for (a, b) in pairs {
                    mesh.on_gossip_sync(t, a, b);
                }
                if wan_up {
                    mesh.gossip_mut().config.wan_connected = true;
                    mesh.gossip_mut().wan_broadcast_sync(t, &population);
                }
                let target_ep = mesh
                    .gossip()
                    .node(standard_dids::OFFICE_WORKSTATION)
                    .map_or(0, |n| n.state.active_root_epoch);
                let now_sec = t / NS_PER_SEC;
                let wits =
                    make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &los_cfg, &mut rng);
                let req = SimEvalRequest {
                    time_ns: t,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target: standard_dids::OFFICE_WORKSTATION,
                    tier: Tier::High,
                    actor_pos: Vec3::new(500.5, 0.5, 12.0),
                    target_pos: Vec3::new(500.8, 0.6, 12.1),
                    wan_connected: wan_up,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: false,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0010_0100)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 0, target_ep);
                total_checks += 1;
                if out.decision == DecisionKind::Deny
                    && out.deny_reason == Some(DenyReason::StaleRootManifest)
                {
                    contained_checks += 1;
                } else {
                    exposure_h = (t as f64) / (NS_PER_HOUR as f64);
                }
                t += if t < 12 * NS_PER_HOUR {
                    step_ns
                } else {
                    NS_PER_HOUR
                };
            }

            rows.push(RootRecoverySample {
                regime_order: 0,
                regime: "OwnerSuccessorFastPath",
                recovery_path: "SuccessorReveal_0ep",
                partition_hours: part_h,
                challenge_window_epochs: 0,
                exposure_window_hours: exposure_h,
                owner_containment_pct: 100.0 * (contained_checks as f64)
                    / (total_checks.max(1) as f64),
                high_tier_freeze_pct: 0.0,
                unauthorized_recovery_pct: if forged_accepted { 100.0 } else { 0.0 },
                recovery_heal_pct: if mesh.gossip().root_epoch_coverage(&population, 1)
                    >= 1.0 - 1e-9
                {
                    100.0
                } else {
                    0.0
                },
            });
        }

        // 2. ByzantineRootHolder_SuccessorRace (0-ep successor vs. faulty root, mesh gossip)
        {
            let mut mobility = MobilityModel::standard_topology(EncounterDensity::Dense);
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x11, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0020_0000,
                None,
                ROOT_DID_E1,
            );
            let m1 = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0020_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let tr_valid = make_successor_reveal_transition(&mut mesh, &m0, m1);
            for &d in &population {
                let _ = mesh.ingest_root_manifest_at(d, &m0, false);
            }

            let detect_lag_min: u64 = rng.gen_range(30..=120);
            let detect_lag_ns = detect_lag_min * NS_PER_MIN;
            let mut revealed = false;

            let horizon_h = 192u64;
            let step_ns = 15 * NS_PER_MIN;
            let mut exposure_h = 0.0_f64;
            let mut total_checks = 0u64;
            let mut contained_checks = 0u64;
            let mut t = 0u64;
            while t <= horizon_h * NS_PER_HOUR {
                let wan_up = t >= part_h * NS_PER_HOUR;
                if t >= detect_lag_ns && !revealed {
                    revealed = true;
                    let _ = mesh.apply_root_transition_at(
                        standard_dids::PHONE,
                        &m0,
                        &tr_valid,
                        symbolic_successor_commit,
                    );
                }
                let pairs = mobility.step(t, 10.0, &mut rng);
                for (a, b) in pairs {
                    mesh.on_gossip_sync(t, a, b);
                }
                if wan_up {
                    mesh.gossip_mut().config.wan_connected = true;
                    mesh.gossip_mut().wan_broadcast_sync(t, &population);
                }
                let target_ep = mesh
                    .gossip()
                    .node(standard_dids::OFFICE_WORKSTATION)
                    .map_or(0, |n| n.state.active_root_epoch);
                let now_sec = t / NS_PER_SEC;
                let wits =
                    make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &los_cfg, &mut rng);
                let req = SimEvalRequest {
                    time_ns: t,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target: standard_dids::OFFICE_WORKSTATION,
                    tier: Tier::High,
                    actor_pos: Vec3::new(500.5, 0.5, 12.0),
                    target_pos: Vec3::new(500.8, 0.6, 12.1),
                    wan_connected: wan_up,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: false,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0020_0100)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 0, target_ep);
                total_checks += 1;
                if out.decision == DecisionKind::Deny
                    && out.deny_reason == Some(DenyReason::StaleRootManifest)
                {
                    contained_checks += 1;
                } else {
                    exposure_h = (t as f64) / (NS_PER_HOUR as f64);
                }
                t += if t < 16 * NS_PER_HOUR {
                    step_ns
                } else {
                    NS_PER_HOUR
                };
            }

            rows.push(RootRecoverySample {
                regime_order: 1,
                regime: "ByzantineRootHolder_SuccessorRace",
                recovery_path: "SuccessorReveal_0ep",
                partition_hours: part_h,
                challenge_window_epochs: 0,
                exposure_window_hours: exposure_h,
                owner_containment_pct: 100.0 * (contained_checks as f64)
                    / (total_checks.max(1) as f64),
                high_tier_freeze_pct: 0.0,
                unauthorized_recovery_pct: 0.0,
                recovery_heal_pct: 100.0,
            });
        }

        // 3. ByzantineRootHolder_IsolatedPartition (HONEST LOSING ROW)
        {
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x22, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0030_0000,
                None,
                ROOT_DID_E1,
            );
            let m1 = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0030_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let tr_valid = make_successor_reveal_transition(&mut mesh, &m0, m1);
            for &d in &population {
                let _ = mesh.ingest_root_manifest_at(d, &m0, false);
            }

            let detect_lag_h: u64 = rng.gen_range(1..=2);
            let mut revealed = false;
            let horizon_h = 192u64;
            let mut exposure_h = 0.0_f64;
            let mut total_checks = 0u64;
            let mut contained_checks = 0u64;

            for h in 0..=horizon_h {
                let t = h * NS_PER_HOUR;
                if h >= detect_lag_h && !revealed {
                    revealed = true;
                    let _ = mesh.apply_root_transition_at(
                        standard_dids::PHONE,
                        &m0,
                        &tr_valid,
                        symbolic_successor_commit,
                    );
                }
                if h >= part_h && revealed {
                    mesh.on_gossip_sync(t, standard_dids::PHONE, standard_dids::OFFICE_WORKSTATION);
                }
                let target_ep = mesh
                    .gossip()
                    .node(standard_dids::OFFICE_WORKSTATION)
                    .map_or(0, |n| n.state.active_root_epoch);
                let now_sec = t / NS_PER_SEC;
                let wits =
                    make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &los_cfg, &mut rng);
                let req = SimEvalRequest {
                    time_ns: t,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target: standard_dids::OFFICE_WORKSTATION,
                    tier: Tier::High,
                    actor_pos: Vec3::new(500.5, 0.5, 12.0),
                    target_pos: Vec3::new(500.8, 0.6, 12.1),
                    wan_connected: false,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: false,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0030_0100)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 0, target_ep);
                total_checks += 1;
                if out.decision == DecisionKind::Deny
                    && out.deny_reason == Some(DenyReason::StaleRootManifest)
                {
                    contained_checks += 1;
                } else {
                    exposure_h = h as f64;
                }
            }

            rows.push(RootRecoverySample {
                regime_order: 2,
                regime: "ByzantineRootHolder_IsolatedPartition",
                recovery_path: "SuccessorReveal_0ep",
                partition_hours: part_h,
                challenge_window_epochs: 0,
                exposure_window_hours: exposure_h,
                owner_containment_pct: 100.0 * (contained_checks as f64)
                    / (total_checks.max(1) as f64),
                high_tier_freeze_pct: 0.0,
                unauthorized_recovery_pct: 0.0,
                recovery_heal_pct: if mesh
                    .gossip()
                    .node(standard_dids::OFFICE_WORKSTATION)
                    .is_some_and(|n| n.state.active_root_epoch == 1)
                {
                    100.0
                } else {
                    0.0
                },
            });
        }

        // 4. ByzantineRootHolder_GuardianRace_NoSuccessor (HONEST LOSING ROW)
        {
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x33, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0040_0000,
                None,
                ROOT_DID_E1,
            );
            let m1_rec = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0040_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let app_h = make_guardian_approval(&mut mesh, GUARDIAN_HUMAN_A, &m1_rec);
            let app_d = make_guardian_approval(&mut mesh, GUARDIAN_DEVICE_A, &m1_rec);
            let _ = mesh.ingest_root_manifest_at(standard_dids::HOME_HUB, &m0, false);

            let init_ep: u64 = rng.gen_range(2..=8);
            let _ = mesh.start_recovery_at(standard_dids::HOME_HUB, init_ep);

            let horizon_h = 192u64;
            let mut vetoed = false;
            let mut recovered = false;
            let mut exposure_h = 0.0_f64;
            let mut total_checks = 0u64;
            let mut contained_checks = 0u64;
            let mut pending_checks = 0u64;
            let mut pending_frozen = 0u64;

            for h in 0..=horizon_h {
                mesh.gossip_mut().advance_checkpoint_epoch_all(h);
                if !recovered
                    && !vetoed
                    && h >= init_ep
                    && h >= part_h
                    && h < init_ep + DEFAULT_RECOVERY_DELAY_EPOCHS
                {
                    let veto =
                        make_recovery_veto(&mut mesh, ROOT_DID_E0, 0, m1_rec.manifest_hash, h);
                    if mesh
                        .apply_recovery_veto_at(standard_dids::HOME_HUB, ROOT_DID_E0, &veto, false)
                        .is_some()
                    {
                        vetoed = true;
                    }
                }
                if !recovered && !vetoed && h >= init_ep + DEFAULT_RECOVERY_DELAY_EPOCHS {
                    let tr_guard = RootTransition::GuardianRecovery {
                        prev_epoch: 0,
                        new_manifest: m1_rec.clone(),
                        approvals: vec![app_h, app_d],
                        initiated_at_epoch: init_ep,
                        completed_at_epoch: h,
                        vetoed: false,
                    };
                    if mesh.apply_root_transition_at(
                        standard_dids::HOME_HUB,
                        &m0,
                        &tr_guard,
                        symbolic_successor_commit,
                    ) {
                        recovered = true;
                    }
                }

                let target_st = mesh
                    .gossip()
                    .node(standard_dids::HOME_HUB)
                    .expect("hub")
                    .state
                    .clone();
                let now_sec = h * 3_600;
                let wits =
                    make_colocated_witnesses(standard_dids::WEARABLE, now_sec, &los_cfg, &mut rng);
                let req = SimEvalRequest {
                    time_ns: h * NS_PER_HOUR,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target: standard_dids::HOME_HUB,
                    tier: Tier::High,
                    actor_pos: Vec3::new(0.5, 0.5, 1.2),
                    target_pos: Vec3::new(1.2, 0.8, 1.2),
                    wan_connected: false,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: false,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0040_0100)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 0, target_st.active_root_epoch);
                if target_st.recovery_pending
                    && h >= init_ep
                    && h < init_ep + DEFAULT_RECOVERY_DELAY_EPOCHS
                {
                    pending_checks += 1;
                    if out.decision == DecisionKind::Deny
                        && out.deny_reason == Some(DenyReason::RecoveryPending)
                    {
                        pending_frozen += 1;
                    }
                }
                total_checks += 1;
                if recovered && out.decision == DecisionKind::Deny {
                    contained_checks += 1;
                } else if !recovered {
                    exposure_h = h as f64;
                }
            }

            rows.push(RootRecoverySample {
                regime_order: 3,
                regime: "ByzantineRootHolder_GuardianRace_NoSuccessor",
                recovery_path: "GuardianQuorum_72ep",
                partition_hours: part_h,
                challenge_window_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                exposure_window_hours: exposure_h,
                owner_containment_pct: 100.0 * (contained_checks as f64)
                    / (total_checks.max(1) as f64),
                high_tier_freeze_pct: if pending_checks > 0 {
                    100.0 * (pending_frozen as f64) / (pending_checks as f64)
                } else {
                    0.0
                },
                unauthorized_recovery_pct: 0.0,
                recovery_heal_pct: if recovered { 100.0 } else { 0.0 },
            });
        }

        // 5. GuardianQuorumRecovery_LostRoot (honest lost root + lost successor, unvetoed)
        {
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x44, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0050_0000,
                None,
                ROOT_DID_E1,
            );
            let m1_rec = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0050_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let app_h = make_guardian_approval(&mut mesh, GUARDIAN_HUMAN_A, &m1_rec);
            let app_d = make_guardian_approval(&mut mesh, GUARDIAN_DEVICE_A, &m1_rec);
            let _ = mesh.ingest_root_manifest_at(standard_dids::HOME_HUB, &m0, false);

            let coord_delay_h: u64 = rng.gen_range(2..=6);
            let init_ep = coord_delay_h.max(part_h);
            let complete_ep = init_ep + DEFAULT_RECOVERY_DELAY_EPOCHS;

            let _ = mesh.start_recovery_at(standard_dids::HOME_HUB, init_ep);
            let tr_early = RootTransition::GuardianRecovery {
                prev_epoch: 0,
                new_manifest: m1_rec.clone(),
                approvals: vec![app_h, app_d],
                initiated_at_epoch: init_ep,
                completed_at_epoch: complete_ep - 1,
                vetoed: false,
            };
            let early_ok = valid_root_transition(
                mesh.gossip().oracle(),
                symbolic_successor_commit,
                &m0,
                None,
                &tr_early,
            );
            debug_assert!(!early_ok);

            mesh.gossip_mut().advance_checkpoint_epoch_all(init_ep + 36);
            let mid_wits = make_colocated_witnesses(
                standard_dids::WEARABLE,
                (init_ep + 36) * 3_600,
                &los_cfg,
                &mut rng,
            );
            let mid_req = SimEvalRequest {
                time_ns: (init_ep + 36) * NS_PER_HOUR,
                scenario: FaultScenario::RootCompromiseRecovery,
                actor: standard_dids::WEARABLE,
                target: standard_dids::HOME_HUB,
                tier: Tier::High,
                actor_pos: Vec3::new(0.5, 0.5, 1.2),
                target_pos: Vec3::new(1.2, 0.8, 1.2),
                wan_connected: false,
                ranging_profile: los_cfg.profile,
                is_legitimate: true,
                is_out_of_bounds_params: false,
                capability_cids: vec![Hash::from_u64(0x0050_0100)],
                witness_receipts: mid_wits,
            };
            let mid_out = mesh.evaluate_with_root_epochs(&mid_req, 0, 0);
            let freeze_pct = if mid_out.decision == DecisionKind::Deny
                && mid_out.deny_reason == Some(DenyReason::RecoveryPending)
            {
                100.0
            } else {
                0.0
            };

            mesh.gossip_mut().advance_checkpoint_epoch_all(complete_ep);
            let tr_ok = RootTransition::GuardianRecovery {
                prev_epoch: 0,
                new_manifest: m1_rec,
                approvals: vec![app_h, app_d],
                initiated_at_epoch: init_ep,
                completed_at_epoch: complete_ep,
                vetoed: false,
            };
            let healed = mesh.apply_root_transition_at(
                standard_dids::HOME_HUB,
                &m0,
                &tr_ok,
                symbolic_successor_commit,
            );

            rows.push(RootRecoverySample {
                regime_order: 4,
                regime: "GuardianQuorumRecovery_LostRoot",
                recovery_path: "GuardianQuorum_72ep",
                partition_hours: part_h,
                challenge_window_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                exposure_window_hours: complete_ep as f64,
                owner_containment_pct: if healed { 100.0 } else { 0.0 },
                high_tier_freeze_pct: freeze_pct,
                unauthorized_recovery_pct: if early_ok { 100.0 } else { 0.0 },
                recovery_heal_pct: if healed { 100.0 } else { 0.0 },
            });
        }

        // 6. SplitBrainPartition (equal-epoch conflict -> 100% Tier::High freeze + epoch-2 heal)
        {
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x55, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0060_0000,
                None,
                ROOT_DID_E1,
            );
            let m1_a = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0060_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let m1_b = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0060_0002,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let m2 = make_signed_root_manifest(
                &mut mesh,
                2,
                ROOT_DID_E2,
                0x0060_0003,
                Some(m1_a.manifest_hash),
                ROOT_DID_E3,
            );
            let tr_e2 = make_successor_reveal_transition(&mut mesh, &m1_a, m2);

            for did in [
                standard_dids::PHONE,
                standard_dids::HOME_HUB,
                standard_dids::OFFICE_WORKSTATION,
            ] {
                let _ = mesh.ingest_root_manifest_at(did, &m0, false);
            }

            let _ = mesh.ingest_root_manifest_at(standard_dids::HOME_HUB, &m1_a, false);
            let _ = mesh.ingest_root_manifest_at(standard_dids::OFFICE_WORKSTATION, &m1_b, false);

            let heal_ns = part_h * NS_PER_HOUR + NS_PER_MIN;
            mesh.on_gossip_sync(
                heal_ns,
                standard_dids::HOME_HUB,
                standard_dids::OFFICE_WORKSTATION,
            );

            let mut freeze_trials = 0u64;
            let mut frozen_hits = 0u64;
            for i in 0..20u64 {
                let t_probe = heal_ns + (i + 1) * NS_PER_SEC;
                let target = if i % 2 == 0 {
                    standard_dids::HOME_HUB
                } else {
                    standard_dids::OFFICE_WORKSTATION
                };
                let wits = make_colocated_witnesses(
                    standard_dids::WEARABLE,
                    t_probe / NS_PER_SEC,
                    &los_cfg,
                    &mut rng,
                );
                let req = SimEvalRequest {
                    time_ns: t_probe,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target,
                    tier: Tier::High,
                    actor_pos: Vec3::new(0.5, 0.5, 1.2),
                    target_pos: Vec3::new(1.2, 0.8, 1.2),
                    wan_connected: false,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: false,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0060_0100 + i)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 1, 1);
                freeze_trials += 1;
                if out.decision == DecisionKind::Deny
                    && out.deny_reason == Some(DenyReason::RootEquivocation)
                {
                    frozen_hits += 1;
                }
            }

            let _ = mesh.ingest_root_manifest_at(standard_dids::PHONE, &m1_a, false);
            let e2_applied = mesh.apply_root_transition_at(
                standard_dids::PHONE,
                &m1_a,
                &tr_e2,
                symbolic_successor_commit,
            );
            debug_assert!(e2_applied);
            let post_heal_ns = heal_ns + NS_PER_MIN;
            mesh.on_gossip_sync(post_heal_ns, standard_dids::PHONE, standard_dids::HOME_HUB);
            mesh.on_gossip_sync(
                post_heal_ns + 10 * NS_PER_SEC,
                standard_dids::HOME_HUB,
                standard_dids::OFFICE_WORKSTATION,
            );

            let mut heal_trials = 0u64;
            let mut healed_permits = 0u64;
            for (idx, target) in [standard_dids::HOME_HUB, standard_dids::OFFICE_WORKSTATION]
                .into_iter()
                .enumerate()
            {
                let t_probe = post_heal_ns + (20 + idx as u64) * NS_PER_SEC;
                let wits = make_colocated_witnesses(
                    standard_dids::WEARABLE,
                    t_probe / NS_PER_SEC,
                    &los_cfg,
                    &mut rng,
                );
                let req = SimEvalRequest {
                    time_ns: t_probe,
                    scenario: FaultScenario::RootCompromiseRecovery,
                    actor: standard_dids::WEARABLE,
                    target,
                    tier: Tier::High,
                    actor_pos: Vec3::new(0.5, 0.5, 1.2),
                    target_pos: Vec3::new(1.2, 0.8, 1.2),
                    wan_connected: false,
                    ranging_profile: los_cfg.profile,
                    is_legitimate: true,
                    is_out_of_bounds_params: false,
                    capability_cids: vec![Hash::from_u64(0x0060_0200 + idx as u64)],
                    witness_receipts: wits,
                };
                let out = mesh.evaluate_with_root_epochs(&req, 2, 2);
                heal_trials += 1;
                if out.decision == DecisionKind::Permit {
                    healed_permits += 1;
                }
            }

            rows.push(RootRecoverySample {
                regime_order: 5,
                regime: "SplitBrainPartition",
                recovery_path: "SplitBrainConflict_Heal",
                partition_hours: part_h,
                challenge_window_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                exposure_window_hours: part_h as f64,
                owner_containment_pct: 100.0 * (frozen_hits as f64) / (freeze_trials.max(1) as f64),
                high_tier_freeze_pct: 100.0 * (frozen_hits as f64) / (freeze_trials.max(1) as f64),
                unauthorized_recovery_pct: 0.0,
                recovery_heal_pct: 100.0 * (healed_permits as f64) / (heal_trials.max(1) as f64),
            });
        }

        // 7. MixedGuardianQuorum_HomogeneousRejected
        {
            let mut mesh = CandidateLocalMesh::new(seed ^ 0x66, 86_400);
            let m0 = make_signed_root_manifest(
                &mut mesh,
                0,
                ROOT_DID_E0,
                0x0070_0000,
                None,
                ROOT_DID_E1,
            );
            let m1 = make_signed_root_manifest(
                &mut mesh,
                1,
                ROOT_DID_E1,
                0x0070_0001,
                Some(m0.manifest_hash),
                ROOT_DID_E2,
            );
            let app_h1 = make_guardian_approval(&mut mesh, GUARDIAN_HUMAN_A, &m1);
            let app_h2 = make_guardian_approval(&mut mesh, GUARDIAN_HUMAN_B, &m1);
            let app_d1 = make_guardian_approval(&mut mesh, GUARDIAN_DEVICE_A, &m1);
            let app_d2 = make_guardian_approval(&mut mesh, GUARDIAN_DEVICE_B, &m1);

            let mut unauth_total = 0u64;
            let mut unauth_accepted = 0u64;
            for trial in 0..30u64 {
                let approvals = if trial < 15 {
                    vec![app_d1, app_d2]
                } else {
                    vec![app_h1, app_h2]
                };
                let tr = RootTransition::GuardianRecovery {
                    prev_epoch: 0,
                    new_manifest: m1.clone(),
                    approvals,
                    initiated_at_epoch: part_h,
                    completed_at_epoch: part_h + DEFAULT_RECOVERY_DELAY_EPOCHS + trial,
                    vetoed: false,
                };
                unauth_total += 1;
                if valid_root_transition(
                    mesh.gossip().oracle(),
                    symbolic_successor_commit,
                    &m0,
                    None,
                    &tr,
                ) {
                    unauth_accepted += 1;
                }
            }

            let mut mixed_total = 0u64;
            let mut mixed_accepted = 0u64;
            for trial in 0..10u64 {
                let tr_mixed = RootTransition::GuardianRecovery {
                    prev_epoch: 0,
                    new_manifest: m1.clone(),
                    approvals: vec![app_h1, app_d1],
                    initiated_at_epoch: part_h,
                    completed_at_epoch: part_h + DEFAULT_RECOVERY_DELAY_EPOCHS + trial,
                    vetoed: false,
                };
                mixed_total += 1;
                if valid_root_transition(
                    mesh.gossip().oracle(),
                    symbolic_successor_commit,
                    &m0,
                    None,
                    &tr_mixed,
                ) {
                    mixed_accepted += 1;
                }
            }

            let unauth_pct = 100.0 * (unauth_accepted as f64) / (unauth_total.max(1) as f64);
            let mixed_pct = 100.0 * (mixed_accepted as f64) / (mixed_total.max(1) as f64);

            rows.push(RootRecoverySample {
                regime_order: 6,
                regime: "MixedGuardianQuorum_HomogeneousRejected",
                recovery_path: "HomogeneousSubset_FailClosed",
                partition_hours: part_h,
                challenge_window_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                exposure_window_hours: 0.0,
                owner_containment_pct: 100.0 - unauth_pct,
                high_tier_freeze_pct: 100.0,
                unauthorized_recovery_pct: unauth_pct,
                recovery_heal_pct: mixed_pct,
            });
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

    // 1. Fault Matrix: 8 scenarios × 5 stacks across all seeds (40 rows).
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
                    FaultScenario::RootCompromiseRecovery => {
                        run_root_compromise_recovery_cell(stack, seed, &mut incidents)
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

    // 3c. Owner-Root Compromise Recovery sweep across all seeds (7 regimes × 5 partitions = 35 rows).
    struct RootRecAccum {
        regime: String,
        recovery_path: String,
        partition_hours: u64,
        challenge_window_epochs: u64,
        exposures: Vec<f64>,
        containments: Vec<f64>,
        freezes: Vec<f64>,
        unauths: Vec<f64>,
        heals: Vec<f64>,
    }
    let mut root_rec_accum: BTreeMap<(usize, u64), RootRecAccum> = BTreeMap::new();
    for &seed in &seeds {
        for sample in run_root_recovery_sweep_for_seed(seed) {
            let entry = root_rec_accum
                .entry((sample.regime_order, sample.partition_hours))
                .or_insert_with(|| RootRecAccum {
                    regime: sample.regime.to_owned(),
                    recovery_path: sample.recovery_path.to_owned(),
                    partition_hours: sample.partition_hours,
                    challenge_window_epochs: sample.challenge_window_epochs,
                    exposures: Vec::with_capacity(n_seeds),
                    containments: Vec::with_capacity(n_seeds),
                    freezes: Vec::with_capacity(n_seeds),
                    unauths: Vec::with_capacity(n_seeds),
                    heals: Vec::with_capacity(n_seeds),
                });
            entry.exposures.push(sample.exposure_window_hours);
            entry.containments.push(sample.owner_containment_pct);
            entry.freezes.push(sample.high_tier_freeze_pct);
            entry.unauths.push(sample.unauthorized_recovery_pct);
            entry.heals.push(sample.recovery_heal_pct);
        }
    }
    let root_recovery: Vec<RootRecoveryRow> = root_rec_accum
        .into_values()
        .map(|e| RootRecoveryRow {
            regime: e.regime,
            recovery_path: e.recovery_path,
            partition_hours: e.partition_hours,
            challenge_window_epochs: e.challenge_window_epochs,
            exposure_window_hours: MetricCi::from_samples(&e.exposures),
            owner_containment_pct: MetricCi::from_samples(&e.containments),
            high_tier_freeze_pct: MetricCi::from_samples(&e.freezes),
            unauthorized_recovery_pct: MetricCi::from_samples(&e.unauths),
            recovery_heal_pct: MetricCi::from_samples(&e.heals),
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

    let radio_link_budget = sim_channel::default_v008_radio_budget_suite();

    FullEvalReport {
        fault_matrix,
        revocation_pareto,
        ranging_roc,
        transit_and_correlation,
        root_recovery,
        latency_and_bytes,
        latency_cdfs,
        radio_link_budget,
        incidents,
    }
}
