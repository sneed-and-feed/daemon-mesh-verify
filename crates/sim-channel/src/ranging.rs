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
                    payload_hash: 0,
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
