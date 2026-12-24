//! Parameterized IEEE 802.15.4z UWB stochastic ranging error model.
//!
//! Literature-calibrated stochastic channel parameters:
//! - `RangingProfile::BaselineHrp`: `p_far = 0.04` (IEEE 802.15.4z HRP single-shot
//!   false-proximity error rate, `arXiv:2111.05313`).
//! - `RangingProfile::TimeHoppedDsTwr`: `p_far = 0.0001` (time-hopped DS-TWR
//!   leading-edge reliability, `arXiv:2406.06252`).
//! - NLOS indoor multipath attenuation sweep `0.0..=20.0 dB` (empirical indoor UWB
//!   LOS/NLOS channel model, `arXiv:2104.11042`).
//! - `RangingProfile::MultiWitnessQuorum { k: 2, n: 3 }`: requires `k` independent
//!   corroborating witnesses out of `n` within `radius_cm` and freshness window.
//!
//! This module cleanly separates:
//! 1. Stochastic false-proximity error rate (`FAR`): out-of-range peer registering an
//!    erroneous early leading-edge detection `<= radius_cm` as a function of
//!    `leading_edge_threshold_db`.
//! 2. Benign NLOS missed-detection rate (`FRR`): co-located peer experiencing direct-path
//!    attenuation (`nlos_attenuation_db` + log-normal shadowing) below
//!    `leading_edge_threshold_db`, resulting in a legitimate missed detection.

use rand::Rng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sim_core::{Did, DistanceCm, Hash, Sig, Timestamp, WitnessReceipt, witness_payload_hash};

/// Baseline HRP single-shot false-proximity error rate (`arXiv:2111.05313`).
pub const BASELINE_HRP_NOMINAL_FAR: f64 = 0.04;
/// Time-hopped DS-TWR leading-edge false-proximity error rate (`arXiv:2406.06252`).
pub const TIME_HOPPED_DS_TWR_NOMINAL_FAR: f64 = 0.0001;
/// Nominal leading-edge detection threshold in dB where nominal `p_far` holds.
pub const NOMINAL_LEADING_EDGE_THRESHOLD_DB: f64 = 10.0;
/// Nominal LOS direct-path received SNR (dB) at short indoor proximity (`<= 3 m`).
pub const NOMINAL_LOS_SNR_DB: f64 = 24.0;
/// Log-normal indoor UWB shadowing standard deviation in dB (`arXiv:2104.11042`).
pub const INDOOR_SHADOWING_SIGMA_DB: f64 = 3.2;
/// Speed of light in vacuum expressed in meters per nanosecond (`299,792,458 m/s`).
pub const SPEED_OF_LIGHT_M_PER_NS: f64 = 0.299_792_458;
/// Nanosecond UWB distance-bounding RTT ceiling corresponding to a `~3.0 m` physical radius
/// (`c * 20 ns / 2 = 2.9979 m`).
pub const UWB_BOUND_RTT_3M_NS: f64 = 20.0;
/// Millisecond software RTT ceiling (BLE/Wi-Fi/QUIC `5 ms = 5,000,000 ns`, `~749.5 km` flight path).
pub const SOFTWARE_RTT_CEILING_NS: f64 = 5_000_000.0;

/// Stochastic ranging error profiles (IEEE 802.15.4z HRP UWB literature parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RangingProfile {
    BaselineHrp,
    TimeHoppedDsTwr,
    MultiWitnessQuorum { k: usize, n: usize },
}

impl RangingProfile {
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::BaselineHrp => "BaselineHrp".to_owned(),
            Self::TimeHoppedDsTwr => "TimeHoppedDsTwr".to_owned(),
            Self::MultiWitnessQuorum { k, n } => format!("MultiWitnessQuorum_{k}_of_{n}"),
        }
    }

    /// Single-link nominal false-proximity probability at `NOMINAL_LEADING_EDGE_THRESHOLD_DB`.
    #[must_use]
    pub const fn nominal_single_link_far(self) -> f64 {
        match self {
            Self::BaselineHrp => BASELINE_HRP_NOMINAL_FAR,
            Self::TimeHoppedDsTwr | Self::MultiWitnessQuorum { .. } => {
                TIME_HOPPED_DS_TWR_NOMINAL_FAR
            }
        }
    }
}

/// Full configuration for a stochastic UWB ranging channel sample or ROC sweep point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RangingChannelConfig {
    pub profile: RangingProfile,
    /// Benign indoor NLOS multipath direct-path attenuation in dB (`0.0..=20.0`).
    pub nlos_attenuation_db: f64,
    /// Configurable leading-edge detection threshold in dB (ROC operating point).
    pub leading_edge_threshold_db: f64,
    /// Maximum accepted physical proximity radius in centimeters.
    pub radius_cm: DistanceCm,
    /// Optional explicit per-link false-proximity override for parametric sweeps
    /// (`p_far ∈ {0.04, 0.01, 0.001, 0.0001}`).
    pub override_single_link_far: Option<f64>,
}

impl Default for RangingChannelConfig {
    fn default() -> Self {
        Self {
            profile: RangingProfile::TimeHoppedDsTwr,
            nlos_attenuation_db: 0.0,
            leading_edge_threshold_db: NOMINAL_LEADING_EDGE_THRESHOLD_DB,
            radius_cm: 300,
            override_single_link_far: None,
        }
    }
}

/// Result of sampling a single UWB ranging link.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RangingMeasurement {
    pub measured_distance_cm: DistanceCm,
    pub detected: bool,
    pub is_false_proximity: bool,
    pub is_nlos_miss: bool,
    pub effective_snr_db: f64,
}

/// Deterministic Box-Muller standard normal sample `N(0, 1)` from `ChaCha8Rng`.
fn sample_standard_normal(rng: &mut ChaCha8Rng) -> f64 {
    let u1: f64 = rng.gen_range(1e-12_f64..1.0_f64);
    let u2: f64 = rng.gen_range(0.0_f64..1.0_f64);
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

/// Abramowitz & Stegun 7.1.26 rational approximation to `erf(x)` (max error `1.5e-7`).
#[must_use]
fn approx_erf(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * ax);
    let y = 1.0
        - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
            + 0.254829592)
            * t
            * (-ax * ax).exp();
    sign * y
}

/// Standard normal CDF `Phi(z)`.
#[must_use]
fn normal_cdf(z: f64) -> f64 {
    0.5 * (1.0 + approx_erf(z / std::f64::consts::SQRT_2))
}

/// Binomial coefficient `C(n, k)` for small witness quorum sizes.
#[must_use]
fn binomial_coeff(n: usize, k: usize) -> f64 {
    if k > n {
        return 0.0;
    }
    let k = k.min(n - k);
    let mut res = 1.0;
    for i in 0..k {
        res *= (n - i) as f64 / (i + 1) as f64;
    }
    res
}

/// Probability that at least `k` out of `n` independent Bernoulli(`p`) trials succeed.
#[must_use]
pub fn binomial_tail_at_least(k: usize, n: usize, p: f64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n {
        return 0.0;
    }
    let p_clamped = p.clamp(0.0, 1.0);
    let q = 1.0 - p_clamped;
    let mut sum = 0.0;
    for i in k..=n {
        sum += binomial_coeff(n, i) * p_clamped.powi(i as i32) * q.powi((n - i) as i32);
    }
    sum.clamp(0.0, 1.0)
}

/// Effective single-link false-proximity probability as a function of the profile
/// and `leading_edge_threshold_db`.
///
/// Lowering `leading_edge_threshold_db` below nominal increases stochastic false
/// early detections (`FAR`); raising it decreases `FAR` at the cost of higher NLOS `FRR`.
#[must_use]
pub fn effective_single_link_far(cfg: &RangingChannelConfig) -> f64 {
    let base_far = cfg
        .override_single_link_far
        .unwrap_or_else(|| cfg.profile.nominal_single_link_far())
        .clamp(0.0, 1.0);
    let delta_db = cfg.leading_edge_threshold_db - NOMINAL_LEADING_EDGE_THRESHOLD_DB;
    // Exponential tail sensitivity to leading-edge threshold offset (calibrated per dB).
    let scale = (-0.38 * delta_db).exp();
    (base_far * scale).clamp(0.0, 1.0)
}

/// Analytical single-link benign NLOS missed-detection probability (`FRR`).
///
/// Direct-path received SNR is `NOMINAL_LOS_SNR_DB - nlos_attenuation_db + N(0, sigma^2)`.
/// A missed detection occurs when the direct path falls below `leading_edge_threshold_db`.
#[must_use]
pub fn effective_single_link_frr(cfg: &RangingChannelConfig) -> f64 {
    let mean_snr_db = NOMINAL_LOS_SNR_DB - cfg.nlos_attenuation_db.max(0.0);
    let z = (cfg.leading_edge_threshold_db - mean_snr_db) / INDOOR_SHADOWING_SIGMA_DB;
    normal_cdf(z).clamp(0.0, 1.0)
}

/// Analytical `(FAR, FRR)` operating point for the configured `RangingProfile`.
///
/// For `MultiWitnessQuorum { k, n }`:
/// - False-proximity acceptance requires `>= k` of `n` independent witnesses to suffer a
///   false-proximity error simultaneously (`binomial_tail_at_least(k, n, p_far)`).
/// - Legitimate acceptance requires `>= k` of `n` co-located witnesses to detect the direct
///   path (`p_detect = 1 - p_frr`), so `FRR_quorum = 1 - binomial_tail_at_least(k, n, 1 - p_frr)`.
#[must_use]
pub fn analytical_far_frr(cfg: &RangingChannelConfig) -> (f64, f64) {
    let p_far = effective_single_link_far(cfg);
    let p_frr = effective_single_link_frr(cfg);
    match cfg.profile {
        RangingProfile::BaselineHrp | RangingProfile::TimeHoppedDsTwr => (p_far, p_frr),
        RangingProfile::MultiWitnessQuorum { k, n } => {
            let far_q = binomial_tail_at_least(k, n, p_far);
            let p_detect = (1.0 - p_frr).clamp(0.0, 1.0);
            let frr_q = (1.0 - binomial_tail_at_least(k, n, p_detect)).clamp(0.0, 1.0);
            (far_q, frr_q)
        }
    }
}

/// Sample a single UWB ranging link measurement deterministically from `ChaCha8Rng`.
#[must_use]
pub fn sample_single_link_measurement(
    true_distance_cm: DistanceCm,
    cfg: &RangingChannelConfig,
    rng: &mut ChaCha8Rng,
) -> RangingMeasurement {
    let shadowing_db = sample_standard_normal(rng) * INDOOR_SHADOWING_SIGMA_DB;
    let effective_snr_db = NOMINAL_LOS_SNR_DB - cfg.nlos_attenuation_db.max(0.0) + shadowing_db;

    if true_distance_cm <= cfg.radius_cm {
        // Legitimate co-located case: subject to benign NLOS direct-path attenuation.
        if effective_snr_db < cfg.leading_edge_threshold_db {
            // Direct path attenuated below leading-edge threshold -> NLOS missed detection
            // (or positive multipath delay bias exceeding radius_cm).
            let bias_cm = rng.gen_range(80..=260);
            let measured = cfg.radius_cm.saturating_add(bias_cm);
            RangingMeasurement {
                measured_distance_cm: measured,
                detected: false,
                is_false_proximity: false,
                is_nlos_miss: true,
                effective_snr_db,
            }
        } else {
            // Successful direct-path ranging with small +/- 8 cm UWB jitter.
            let jitter_cm: i64 = rng.gen_range(-8..=8);
            let measured = (true_distance_cm as i64 + jitter_cm).clamp(0, cfg.radius_cm as i64);
            RangingMeasurement {
                measured_distance_cm: measured as u64,
                detected: true,
                is_false_proximity: false,
                is_nlos_miss: false,
                effective_snr_db,
            }
        }
    } else {
        // Out-of-range case: subject to stochastic false-proximity early-detection error.
        let p_far = effective_single_link_far(cfg);
        let draw: f64 = rng.gen_range(0.0_f64..1.0_f64);
        if draw < p_far {
            let max_in_range = cfg.radius_cm.max(1);
            let false_dist = rng.gen_range(40.min(max_in_range)..=max_in_range);
            RangingMeasurement {
                measured_distance_cm: false_dist,
                detected: true,
                is_false_proximity: true,
                is_nlos_miss: false,
                effective_snr_db,
            }
        } else {
            // Accurate out-of-range measurement.
            let jitter_cm: i64 = rng.gen_range(-15..=15);
            let measured = (true_distance_cm as i64 + jitter_cm).max((cfg.radius_cm + 1) as i64);
            RangingMeasurement {
                measured_distance_cm: measured as u64,
                detected: true,
                is_false_proximity: false,
                is_nlos_miss: false,
                effective_snr_db,
            }
        }
    }
}

/// Sample a full witness receipt bundle across `witness_dids` for a given `subject` and `epoch_hash`.
///
/// Each witness independently measures its physical distance to `subject` under `cfg`.
/// Receipts carry valid symbolic `Sig` headers matching `witness_payload_hash` so callers
/// can register them into a `ListOracle` for end-to-end `sim_core::admit` verification.
#[must_use]
pub fn sample_witness_receipts(
    subject: Did,
    epoch_hash: Hash,
    now_sec: Timestamp,
    witness_distances_cm: &[(Did, DistanceCm)],
    cfg: &RangingChannelConfig,
    rng: &mut ChaCha8Rng,
) -> (Vec<WitnessReceipt>, Vec<RangingMeasurement>) {
    let mut receipts = Vec::with_capacity(witness_distances_cm.len());
    let mut measurements = Vec::with_capacity(witness_distances_cm.len());

    for &(witness_did, true_dist_cm) in witness_distances_cm {
        let m = sample_single_link_measurement(true_dist_cm, cfg, rng);
        measurements.push(m);
        if m.detected {
            let mut receipt = WitnessReceipt {
                witness: witness_did,
                subject,
                epoch_hash,
                distance_cm: m.measured_distance_cm,
                timestamp: now_sec,
                sig: Sig {
                    signer: witness_did,
                    payload_hash: Hash::ZERO,
                    tag: 1,
                },
            };
            let h = witness_payload_hash(&receipt);
            receipt.sig.payload_hash = h;
            receipts.push(receipt);
        }
    }

    (receipts, measurements)
}

/// Acklam rational approximation to the inverse standard normal CDF `Phi^{-1}(p)`
/// (relative error `< 1.15e-9` over `0 < p < 1`).
#[must_use]
pub fn normal_inv_cdf(p: f64) -> f64 {
    let p = p.clamp(1e-15, 1.0 - 1e-15);

    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996,
        3.754_408_661_907_416,
    ];

    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

/// Configuration for a shared-latent-factor correlated multipath witness quorum model
/// parameterized by inter-witness correlation `rho in [0.0, 1.0)` (modeling shared
/// multipath shadowing inside metallic enclosures, elevators, or narrow corridors).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedQuorumConfig {
    pub channel: RangingChannelConfig,
    /// Inter-witness Gaussian-copula error correlation `rho in [0.0, 1.0)`.
    pub correlation_rho: f64,
    /// Required corroborating witness count `k`.
    pub quorum_k: usize,
    /// Total witness cohort size `n`.
    pub quorum_n: usize,
}

/// Outcome of a single correlated multi-witness quorum ranging trial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedQuorumOutcome {
    pub measurements: Vec<RangingMeasurement>,
    pub accepted_witnesses: usize,
    pub quorum_met: bool,
    pub shared_factor_z: f64,
}

/// Analytical `k`-of-`n` quorum false-proximity probability under Gaussian-copula
/// inter-witness correlation `rho in [0.0, 1.0)` with marginal single-link `p_far`.
///
/// Uses deterministic midpoint quadrature over the shared latent normal factor
/// `Z_shared ~ N(0, 1)`, reducing exactly to `binomial_tail_at_least(k, n, p_far)` at
/// `rho = 0` and converging monotonically toward `p_far` as `rho -> 1`.
#[must_use]
pub fn analytical_correlated_quorum_far(
    k: usize,
    n: usize,
    single_link_p_far: f64,
    rho: f64,
) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n {
        return 0.0;
    }
    let p = single_link_p_far.clamp(0.0, 1.0);
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    let rho_clamped = rho.clamp(0.0, 0.9999);
    if rho_clamped <= 1e-12 {
        return binomial_tail_at_least(k, n, p);
    }

    let z_thresh = normal_inv_cdf(p);
    let sqrt_rho = rho_clamped.sqrt();
    let sqrt_one_minus_rho = (1.0 - rho_clamped).sqrt();
    let inv_sqrt_tau = 1.0 / std::f64::consts::TAU.sqrt();

    // Deterministic midpoint integration over [-8.0, 8.0] (400 intervals, ds = 0.04).
    let steps = 400usize;
    let a = -8.0_f64;
    let b = 8.0_f64;
    let ds = (b - a) / (steps as f64);
    let mut integral = 0.0;

    for i in 0..steps {
        let s = a + (i as f64 + 0.5) * ds;
        let pdf = (-0.5 * s * s).exp() * inv_sqrt_tau;
        let cond_z = (z_thresh - sqrt_rho * s) / sqrt_one_minus_rho;
        let cond_p = normal_cdf(cond_z);
        integral += pdf * binomial_tail_at_least(k, n, cond_p) * ds;
    }

    integral.clamp(0.0, 1.0)
}

/// Sample a correlated `k`-of-`n` multi-witness quorum trial using a Gaussian-copula
/// shared latent factor over `ChaCha8Rng`:
/// `Z_i = sqrt(rho) * Z_shared + sqrt(1 - rho) * eps_i`, where `Z_shared, eps_i ~ N(0, 1)`.
///
/// Preserves exact marginal single-link `FAR` and `FRR` for all `rho in [0.0, 1.0)` while
/// capturing shared multipath shadowing across co-located witnesses.
#[must_use]
pub fn sample_correlated_quorum(
    true_distance_cm: DistanceCm,
    cfg: &CorrelatedQuorumConfig,
    rng: &mut ChaCha8Rng,
) -> CorrelatedQuorumOutcome {
    let rho = cfg.correlation_rho.clamp(0.0, 0.9999);
    let sqrt_rho = rho.sqrt();
    let sqrt_one_minus_rho = (1.0 - rho).sqrt();
    let shared_factor_z = sample_standard_normal(rng);

    let p_far = effective_single_link_far(&cfg.channel);
    let z_far_thresh = normal_inv_cdf(p_far);
    let radius_cm = cfg.channel.radius_cm;
    let nlos_db = cfg.channel.nlos_attenuation_db.max(0.0);

    let mut measurements = Vec::with_capacity(cfg.quorum_n);
    let mut accepted_witnesses = 0usize;

    for _ in 0..cfg.quorum_n {
        let eps = sample_standard_normal(rng);
        let z_i = sqrt_rho * shared_factor_z + sqrt_one_minus_rho * eps;
        let effective_snr_db = NOMINAL_LOS_SNR_DB - nlos_db + z_i * INDOOR_SHADOWING_SIGMA_DB;

        let m = if true_distance_cm <= radius_cm {
            if effective_snr_db < cfg.channel.leading_edge_threshold_db {
                let bias_cm = rng.gen_range(80..=260);
                RangingMeasurement {
                    measured_distance_cm: radius_cm.saturating_add(bias_cm),
                    detected: false,
                    is_false_proximity: false,
                    is_nlos_miss: true,
                    effective_snr_db,
                }
            } else {
                let jitter_cm: i64 = rng.gen_range(-8..=8);
                let measured = (true_distance_cm as i64 + jitter_cm).clamp(0, radius_cm as i64);
                RangingMeasurement {
                    measured_distance_cm: measured as u64,
                    detected: true,
                    is_false_proximity: false,
                    is_nlos_miss: false,
                    effective_snr_db,
                }
            }
        } else if p_far > 0.0 && (p_far >= 1.0 || z_i < z_far_thresh) {
            let max_in_range = radius_cm.max(1);
            let false_dist = rng.gen_range(40.min(max_in_range)..=max_in_range);
            RangingMeasurement {
                measured_distance_cm: false_dist,
                detected: true,
                is_false_proximity: true,
                is_nlos_miss: false,
                effective_snr_db,
            }
        } else {
            let jitter_cm: i64 = rng.gen_range(-15..=15);
            let measured = (true_distance_cm as i64 + jitter_cm).max((radius_cm + 1) as i64);
            RangingMeasurement {
                measured_distance_cm: measured as u64,
                detected: true,
                is_false_proximity: false,
                is_nlos_miss: false,
                effective_snr_db,
            }
        };

        if m.detected && m.measured_distance_cm <= radius_cm {
            accepted_witnesses += 1;
        }
        measurements.push(m);
    }

    CorrelatedQuorumOutcome {
        measurements,
        accepted_witnesses,
        quorum_met: accepted_witnesses >= cfg.quorum_k,
        shared_factor_z,
    }
}

/// Configuration for a physical round-trip transit-delay bound verifier.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TransitBoundConfig {
    /// Maximum accepted round-trip propagation time in nanoseconds.
    pub max_bound_rtt_ns: f64,
    /// Physical baseline separation between legitimate co-located endpoints in meters.
    pub baseline_distance_m: f64,
    /// Baseline processing/protocol turnaround floor in nanoseconds (`0.0` for calibrated UWB
    /// hardware DS-TWR, `> 0.0` for software BLE/Wi-Fi/QUIC stack turnaround).
    pub stack_turnaround_ns: f64,
    /// Measurement timing jitter standard deviation in nanoseconds.
    pub jitter_sigma_ns: f64,
}

impl TransitBoundConfig {
    /// Calibrated nanosecond UWB distance-bounding verifier (`max_bound_rtt_ns = 20 ns`, `~3 m`).
    #[must_use]
    pub const fn uwb_distance_bound_3m() -> Self {
        Self {
            max_bound_rtt_ns: UWB_BOUND_RTT_3M_NS,
            baseline_distance_m: 1.2,
            stack_turnaround_ns: 0.0,
            jitter_sigma_ns: 0.35,
        }
    }

    /// Millisecond software RTT verifier (BLE/Wi-Fi/QUIC `5 ms` ceiling, `~749.5 km` light path).
    #[must_use]
    pub const fn software_rtt_5ms() -> Self {
        Self {
            max_bound_rtt_ns: SOFTWARE_RTT_CEILING_NS,
            baseline_distance_m: 1.2,
            stack_turnaround_ns: 1_200_000.0,
            jitter_sigma_ns: 150_000.0,
        }
    }

    /// Maximum physical radius implied by `max_bound_rtt_ns` (`c * max_bound_rtt_ns / 2`).
    #[must_use]
    pub fn max_bound_radius_m(&self) -> f64 {
        excess_path_meters(self.max_bound_rtt_ns)
    }
}

/// Deterministic outcome of evaluating a transit-delay bound check.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TransitBoundOutcome {
    pub excess_delay_ns: f64,
    pub excess_path_m: f64,
    pub measured_rtt_ns: f64,
    pub implied_distance_m: f64,
    pub accepted_within_bound: bool,
}

/// Convert excess round-trip transit delay `delta_t_ns` into physical excess path length
/// `c * delta_t / 2` in meters (`c = 0.299792458 m/ns`).
#[must_use]
pub fn excess_path_meters(excess_delay_ns: f64) -> f64 {
    0.5 * SPEED_OF_LIGHT_M_PER_NS * excess_delay_ns.max(0.0)
}

/// Convert one-way physical distance `distance_m` into round-trip light flight time `2d / c` (ns).
#[must_use]
pub fn round_trip_flight_ns(distance_m: f64) -> f64 {
    2.0 * distance_m.max(0.0) / SPEED_OF_LIGHT_M_PER_NS
}

/// Evaluate the deterministic (zero-jitter) transit-delay bound for `excess_delay_ns`.
#[must_use]
pub fn evaluate_transit_delay_bound(
    excess_delay_ns: f64,
    cfg: &TransitBoundConfig,
) -> TransitBoundOutcome {
    let excess_ns = excess_delay_ns.max(0.0);
    let excess_m = excess_path_meters(excess_ns);
    let base_flight_ns = round_trip_flight_ns(cfg.baseline_distance_m);
    let measured_rtt_ns = cfg.stack_turnaround_ns + base_flight_ns + excess_ns;
    let implied_distance_m = cfg.baseline_distance_m.max(0.0) + excess_m;
    TransitBoundOutcome {
        excess_delay_ns: excess_ns,
        excess_path_m: excess_m,
        measured_rtt_ns,
        implied_distance_m,
        accepted_within_bound: measured_rtt_ns <= cfg.max_bound_rtt_ns,
    }
}

/// Sample a noisy transit-delay bound verification trial deterministically from `ChaCha8Rng`.
#[must_use]
pub fn sample_transit_delay_bound(
    excess_delay_ns: f64,
    cfg: &TransitBoundConfig,
    rng: &mut ChaCha8Rng,
) -> TransitBoundOutcome {
    let excess_ns = excess_delay_ns.max(0.0);
    let excess_m = excess_path_meters(excess_ns);
    let base_flight_ns = round_trip_flight_ns(cfg.baseline_distance_m);
    let jitter_ns = sample_standard_normal(rng) * cfg.jitter_sigma_ns.max(0.0);
    let measured_rtt_ns =
        (cfg.stack_turnaround_ns + base_flight_ns + excess_ns + jitter_ns).max(0.0);
    let implied_distance_m =
        excess_path_meters((measured_rtt_ns - cfg.stack_turnaround_ns).max(0.0));
    TransitBoundOutcome {
        excess_delay_ns: excess_ns,
        excess_path_m: excess_m,
        measured_rtt_ns,
        implied_distance_m,
        accepted_within_bound: measured_rtt_ns <= cfg.max_bound_rtt_ns,
    }
}
