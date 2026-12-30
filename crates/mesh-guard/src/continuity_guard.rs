//! Reference Monitor Invariant I7: Behavioral Continuity (`CyclicThrashDetector`),
//! Pure-Integer 3-Point Discrete Morse Spend-Spike Deferral (`IntegerMorseSpendGate`),
//! and Multi-Scale Chiral Dyadic Besov Banach Guard (`DyadicBanachGuard`).
//!
//! Distills the reversible-cycle (`H_clock`) vs. causal-sink (`H_nope`) decomposition,
//! 3-point discrete Morse strict-extremum test, and 8-shell Littlewood–Paley chiral dyadic
//! Besov `B^s_{infty, 1}` cascade into zero-float, `#![forbid(unsafe_code)]`,
//! `BTreeMap`/`VecDeque`/fixed-array integer and BLAKE3-digest arithmetic.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use mesh_iroh::chiral_dyadic::{ChiralDyadicCell64, DYADIC_SHELLS, HelicalPhaseT2};
use serde::{Deserialize, Serialize};
use sim_core::{Cid, blake3_cid};

/// Fixed ring-buffer capacity for [`CyclicThrashDetector`] (supports periods `k in 1..=4`
/// up to 4 full consecutive cycles = 16 invocations).
pub const CONTINUITY_RING_CAPACITY: usize = 16;

/// Maximum oscillation period `k` inspected by [`CyclicThrashDetector`] (`k in {1, 2, 3, 4}`).
pub const MAX_THRASH_PERIOD_K: u8 = 4;

/// Domain separation prefix for hashing `(server_id, tool_name)` into a [`Cid`].
pub const DOMAIN_CONTINUITY_TOOL_ID: &[u8] = b"daemon-mesh/v1/continuity-tool-id";

/// Domain separation prefix for fallback argument digests when no explicit `args_cid` is given.
pub const DOMAIN_CONTINUITY_DEFAULT_ARGS: &[u8] = b"daemon-mesh/v1/continuity-default-args";

/// Default integer multiplier (`chi2_integer_ratio`) for [`MorseSpendGateConfig`].
pub const DEFAULT_MORSE_CHI2_INTEGER_RATIO: u32 = 4;

/// Default minimum integer EWMA delta floor (in spend/resource units) for [`MorseSpendGateConfig`].
pub const DEFAULT_MORSE_MIN_BASELINE_DELTA: i64 = 100;

/// Default EWMA smoothing shift (`alpha = 1 / 2^3 = 1/8`) for [`MorseSpendGateConfig`].
pub const DEFAULT_MORSE_EWMA_SHIFT: u8 = 3;

/// Compute a deterministic domain-separated BLAKE3 [`Cid`] for `(server_id, tool_name)`.
#[must_use]
pub fn tool_name_cid(server_id: &str, tool_name: &str) -> Cid {
    let mut buf = Vec::with_capacity(server_id.len() + tool_name.len() + 16);
    buf.extend_from_slice(&(server_id.len() as u64).to_be_bytes());
    buf.extend_from_slice(server_id.as_bytes());
    buf.extend_from_slice(&(tool_name.len() as u64).to_be_bytes());
    buf.extend_from_slice(tool_name.as_bytes());
    blake3_cid(DOMAIN_CONTINUITY_TOOL_ID, &buf)
}

/// Pure-integer 3-point discrete Morse product `I_Morse = (s_curr - s_prev) * (s_curr - s_next)`
/// evaluated in `i128` intermediates with saturating multiplication so extreme `i64` inputs
/// never overflow or panic while preserving exact sign (`> 0`, `== 0`, `< 0`).
#[must_use]
pub const fn discrete_morse_product_i128(s_prev: i64, s_curr: i64, s_next: i64) -> i128 {
    let delta_minus = (s_curr as i128) - (s_prev as i128);
    let delta_plus = (s_curr as i128) - (s_next as i128);
    delta_minus.saturating_mul(delta_plus)
}

/// Return `true` iff `s_curr` is a strict local extremum (peak or trough) relative to
/// `s_prev` and `s_next`, i.e., `(s_curr - s_prev) * (s_curr - s_next) > 0`.
#[must_use]
pub const fn is_strict_morse_extremum(s_prev: i64, s_curr: i64, s_next: i64) -> bool {
    discrete_morse_product_i128(s_prev, s_curr, s_next) > 0
}

// ---------------------------------------------------------------------------
// 1. Cyclic Thrash Detector (Invariant I7 — H_clock vs. H_nope)
// ---------------------------------------------------------------------------

/// Canonical fingerprint of a single mediated tool invocation recorded by
/// [`CyclicThrashDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvocationFingerprint {
    /// Deterministic BLAKE3 [`Cid`] identifying `(server_id, tool_name)`.
    pub tool_cid: Cid,
    /// Deterministic BLAKE3 [`Cid`] over the canonicalized tool arguments.
    pub args_cid: Cid,
    /// Optional causal state-progress digest (e.g., cursor/generation CID).
    /// Progressing digests across calls break periodic equality (`F_t != F_{t-k}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_progress_digest: Option<Cid>,
    /// `true` if the invocation mutates external world state or spends session budget
    /// (nonzero causal sink `sigma > 0`); `false` for zero-sink / read-only calls (`sigma = 0`).
    pub mutates_world: bool,
}

impl InvocationFingerprint {
    /// Construct a fingerprint with no explicit `state_progress_digest`.
    #[must_use]
    pub const fn new(tool_cid: Cid, args_cid: Cid, mutates_world: bool) -> Self {
        Self {
            tool_cid,
            args_cid,
            state_progress_digest: None,
            mutates_world,
        }
    }

    /// Construct a fingerprint carrying an optional causal `state_progress_digest`.
    #[must_use]
    pub const fn with_progress(
        tool_cid: Cid,
        args_cid: Cid,
        state_progress_digest: Option<Cid>,
        mutates_world: bool,
    ) -> Self {
        Self {
            tool_cid,
            args_cid,
            state_progress_digest,
            mutates_world,
        }
    }
}

/// Deterministic verdict returned by [`CyclicThrashDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContinuityVerdict {
    /// Invocation exhibits causal progress or stays within the allowed repeat threshold.
    CausalProgress,
    /// Invocation completes a zero-sink (`sigma = 0`) periodic thrash cycle of minimal
    /// fundamental period `period_k in 1..=4` across `cycle_count` consecutive identical cycles
    /// (`cycle_count >= min_repeats + 1`).
    CyclicThrash { period_k: u8, cycle_count: u8 },
}

/// Bounded-memory (`CONTINUITY_RING_CAPACITY = 16`) deterministic cyclic thrash detector.
///
/// Inspects candidate periods `k in {1, 2, 3, 4}` in ascending order (reporting the
/// smallest fundamental period) and flags [`ContinuityVerdict::CyclicThrash`] iff
/// `F_i == F_{i-k}` with `!F_i.mutates_world && !F_{i-k}.mutates_world` holds across
/// at least `min_repeats * k` consecutive trailing positions (`min_repeats + 1` consecutive
/// identical zero-sink cycles).
///
/// Setting `min_repeats == 0` disables thrash quarantine (always returns
/// [`ContinuityVerdict::CausalProgress`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CyclicThrashDetector {
    min_repeats: u8,
    ring: VecDeque<InvocationFingerprint>,
}

impl CyclicThrashDetector {
    /// Construct a fresh [`CyclicThrashDetector`] requiring `min_repeats` consecutive
    /// identical period repeats (`min_repeats + 1` total consecutive cycles) to quarantine.
    #[must_use]
    pub fn new(min_repeats: u8) -> Self {
        Self {
            min_repeats,
            ring: VecDeque::with_capacity(CONTINUITY_RING_CAPACITY),
        }
    }

    /// Configured minimum consecutive period repeat threshold (`0` = disabled).
    #[must_use]
    pub const fn min_repeats(&self) -> u8 {
        self.min_repeats
    }

    /// Current number of committed fingerprints retained in the bounded ring (`<= 16`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// Return `true` iff no invocations have been committed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Clear all recorded fingerprints from the bounded ring.
    pub fn clear(&mut self) {
        self.ring.clear();
    }

    /// Borrow the underlying chronological ring buffer (oldest at index 0).
    #[must_use]
    pub const fn ring(&self) -> &VecDeque<InvocationFingerprint> {
        &self.ring
    }

    /// Side-effect-free lookup into the virtual post-append sliding window of length
    /// `virtual_len = min(self.ring.len() + 1, CONTINUITY_RING_CAPACITY)`.
    fn window_get(
        &self,
        candidate: InvocationFingerprint,
        idx: usize,
        virtual_len: usize,
    ) -> InvocationFingerprint {
        debug_assert!(idx < virtual_len);
        if idx + 1 == virtual_len {
            candidate
        } else if self.ring.len() < CONTINUITY_RING_CAPACITY {
            self.ring[idx]
        } else {
            // Ring is full (16); appending candidate conceptually evicts index 0.
            self.ring[idx + 1]
        }
    }

    /// Pure, side-effect-free check evaluating whether appending `candidate` completes
    /// a zero-sink cyclic thrash loop for any period `k in 1..=4`.
    #[must_use]
    pub fn check(&self, candidate: InvocationFingerprint) -> ContinuityVerdict {
        if self.min_repeats == 0 || candidate.mutates_world {
            return ContinuityVerdict::CausalProgress;
        }

        let virtual_len = if self.ring.len() < CONTINUITY_RING_CAPACITY {
            self.ring.len() + 1
        } else {
            CONTINUITY_RING_CAPACITY
        };

        let min_rep = usize::from(self.min_repeats);

        for k in 1..=MAX_THRASH_PERIOD_K {
            let k_usize = usize::from(k);
            let needed_matches = min_rep.saturating_mul(k_usize);
            let needed_len = needed_matches.saturating_add(k_usize);
            if virtual_len < needed_len {
                continue;
            }

            let mut matched: usize = 0;
            let mut offset: usize = 0;
            while offset + k_usize < virtual_len {
                let hi_idx = virtual_len - 1 - offset;
                let lo_idx = hi_idx - k_usize;
                let hi = self.window_get(candidate, hi_idx, virtual_len);
                let lo = self.window_get(candidate, lo_idx, virtual_len);
                if hi.mutates_world || lo.mutates_world || hi != lo {
                    break;
                }
                matched += 1;
                offset += 1;
            }

            if matched >= needed_matches {
                let full_repeats = matched / k_usize;
                // `virtual_len <= CONTINUITY_RING_CAPACITY (16)` so `full_repeats + 1 <= 16`.
                let cycle_count = u8::try_from(full_repeats.saturating_add(1)).unwrap_or(u8::MAX);
                return ContinuityVerdict::CyclicThrash {
                    period_k: k,
                    cycle_count,
                };
            }
        }

        ContinuityVerdict::CausalProgress
    }

    /// Commit `fp` to the bounded ring buffer, evicting the oldest entry if full.
    pub fn record(&mut self, fp: InvocationFingerprint) {
        if self.ring.len() >= CONTINUITY_RING_CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back(fp);
    }

    /// Evaluate `fp` and commit it to the ring iff it is [`ContinuityVerdict::CausalProgress`].
    ///
    /// When [`ContinuityVerdict::CyclicThrash`] is returned, the ring is left unchanged
    /// (fail-closed quarantine) so repeated retries remain blocked while a genuinely
    /// novel or world-mutating call immediately recovers.
    pub fn observe(&mut self, fp: InvocationFingerprint) -> ContinuityVerdict {
        let verdict = self.check(fp);
        if verdict == ContinuityVerdict::CausalProgress {
            self.record(fp);
        }
        verdict
    }
}

// ---------------------------------------------------------------------------
// 2. Pure-Integer 3-Point Discrete Morse Spend Gate
// ---------------------------------------------------------------------------

const fn default_morse_chi2_integer_ratio() -> u32 {
    DEFAULT_MORSE_CHI2_INTEGER_RATIO
}

const fn default_morse_min_baseline_delta() -> i64 {
    DEFAULT_MORSE_MIN_BASELINE_DELTA
}

const fn default_morse_ewma_shift() -> u8 {
    DEFAULT_MORSE_EWMA_SHIFT
}

const fn default_morse_enforce_pending_hold() -> bool {
    true
}

/// Configuration for [`IntegerMorseSpendGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MorseSpendGateConfig {
    /// Integer ratio threshold: a sudden single-call jump `|s_t - s_{t-1}|` strictly
    /// exceeding `chi2_integer_ratio * max(ewma_abs_delta, min_baseline_delta)` without
    /// policy pre-authorization enters a 1-call `PendingImpulse` hold.
    #[serde(default = "default_morse_chi2_integer_ratio")]
    pub chi2_integer_ratio: u32,
    /// Integer lower bound on `ewma_abs_delta` (in spend/resource units, clamped to `>= 1`).
    #[serde(default = "default_morse_min_baseline_delta")]
    pub min_baseline_delta: i64,
    /// Power-of-two smoothing shift for the integer EWMA (`alpha = 1 / 2^ewma_shift`,
    /// clamped to `1..=16`; default `3` = `1/8`).
    #[serde(default = "default_morse_ewma_shift")]
    pub ewma_shift: u8,
    /// When `true` (default), entering `PendingImpulse` denies the lease reservation
    /// fail-closed (`LeaseDenialReason::MorseSpendImpulseDeferred`) until confirmed by
    /// a sustained follow-up call or pre-authorized by policy.
    #[serde(default = "default_morse_enforce_pending_hold")]
    pub enforce_pending_hold: bool,
    /// Optional pre-seeded baseline spend value. When `None` (default), the first observed
    /// spend sample establishes the baseline as `Nominal`. When `Some(b)`, even the very
    /// first call is compared against `b`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_baseline_spend: Option<i64>,
}

impl Default for MorseSpendGateConfig {
    fn default() -> Self {
        Self {
            chi2_integer_ratio: DEFAULT_MORSE_CHI2_INTEGER_RATIO,
            min_baseline_delta: DEFAULT_MORSE_MIN_BASELINE_DELTA,
            ewma_shift: DEFAULT_MORSE_EWMA_SHIFT,
            enforce_pending_hold: true,
            initial_baseline_spend: None,
        }
    }
}

/// Discrete 4-state regime of [`IntegerMorseSpendGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MorseSpendStatus {
    Nominal,
    PendingImpulse,
    StepConfirmed,
    ImpulseRejected,
}

/// Outcome returned by [`IntegerMorseSpendGate::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MorseSpendVerdict {
    /// Spend delta lies within the adaptive integer EWMA envelope.
    Nominal { value: i64, ewma_abs_delta: i64 },
    /// Sudden spend jump was explicitly pre-authorized by policy; accepted immediately.
    PreAuthorized { value: i64 },
    /// Sudden un-authorized single-call jump exceeded `chi2_integer_ratio * ewma_abs_delta`;
    /// deferred for 1-call discrete Morse confirmation.
    PendingImpulse {
        proposed: i64,
        baseline: i64,
        threshold_delta: i128,
    },
    /// 3-point discrete Morse product `I_Morse > 0` confirmed the deferred value was an
    /// isolated spike returning toward baseline; spike rejected and recovered value accepted.
    ImpulseRejected {
        i_morse: i128,
        rejected_value: i64,
        recovered_value: i64,
    },
    /// Follow-up call confirmed a sustained step transition in the impulse direction.
    StepConfirmed { i_morse: i128, confirmed_value: i64 },
}

/// Pure-integer 3-point discrete Morse spend-spike gate with 1-call causal deferral.
///
/// Uses `i128` intermediates throughout so arbitrary `i64` inputs (including `i64::MIN`
/// and `i64::MAX`) are strictly panic-free and overflow-safe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegerMorseSpendGate {
    config: MorseSpendGateConfig,
    initialized: bool,
    status: MorseSpendStatus,
    last_accepted: i64,
    pending_value: Option<i64>,
    ewma_abs_delta: i64,
    total_rejected_impulses: u64,
    total_confirmed_steps: u64,
}

impl IntegerMorseSpendGate {
    /// Construct a fresh [`IntegerMorseSpendGate`] governed by `config`.
    #[must_use]
    pub fn new(config: MorseSpendGateConfig) -> Self {
        let floor = config.min_baseline_delta.max(1);
        let (initialized, last_accepted) = match config.initial_baseline_spend {
            Some(base) => (true, base),
            None => (false, 0),
        };
        Self {
            config,
            initialized,
            status: MorseSpendStatus::Nominal,
            last_accepted,
            pending_value: None,
            ewma_abs_delta: floor,
            total_rejected_impulses: 0,
            total_confirmed_steps: 0,
        }
    }

    /// Borrow the active [`MorseSpendGateConfig`].
    #[must_use]
    pub const fn config(&self) -> MorseSpendGateConfig {
        self.config
    }

    /// Current discrete 4-state status of the gate.
    #[must_use]
    pub const fn status(&self) -> MorseSpendStatus {
        self.status
    }

    /// Return `true` iff a deferred impulse is awaiting 3-point Morse resolution.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.pending_value.is_some()
    }

    /// Return `true` iff the gate has established an initial spend baseline.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Return the last accepted baseline spend value, if initialized.
    #[must_use]
    pub const fn last_accepted(&self) -> Option<i64> {
        if self.initialized {
            Some(self.last_accepted)
        } else {
            None
        }
    }

    /// Return the currently deferred impulse value, if any.
    #[must_use]
    pub const fn pending_value(&self) -> Option<i64> {
        self.pending_value
    }

    /// Current integer EWMA of absolute single-step spend deltas.
    #[must_use]
    pub const fn ewma_abs_delta(&self) -> i64 {
        self.ewma_abs_delta
    }

    /// Total number of isolated spend spikes rejected via `I_Morse > 0`.
    #[must_use]
    pub const fn total_rejected_impulses(&self) -> u64 {
        self.total_rejected_impulses
    }

    /// Total number of sustained step transitions confirmed.
    #[must_use]
    pub const fn total_confirmed_steps(&self) -> u64 {
        self.total_confirmed_steps
    }

    fn update_ewma(&mut self, abs_delta: i128) {
        let floor = i128::from(self.config.min_baseline_delta.max(1));
        let shift = u32::from(self.config.ewma_shift.clamp(1, 16));
        let weight_old = (1i128 << shift) - 1;
        let prev = i128::from(self.ewma_abs_delta).max(floor);
        let blended = prev.saturating_mul(weight_old).saturating_add(abs_delta) >> shift;
        let clamped = blended.clamp(floor, i128::from(i64::MAX));
        self.ewma_abs_delta = clamped as i64;
    }

    /// Evaluate the next integer spend/resource observation `spend_units`.
    ///
    /// - If `pre_authorized == true`, accepts immediately without deferral and updates
    ///   the baseline and EWMA.
    /// - If a `PendingImpulse` is currently held (`s_t`), resolves the 3-point discrete
    ///   Morse product `I_Morse = (s_t - s_{t-1}) * (s_t - s_{t+1})` using `i128`
    ///   intermediates into either [`MorseSpendVerdict::ImpulseRejected`] (isolated spike)
    ///   or [`MorseSpendVerdict::StepConfirmed`] (sustained step).
    /// - Otherwise, checks `|s_t - s_{t-1}| > chi2_integer_ratio * max(ewma_abs_delta, min_baseline_delta)`:
    ///   entering [`MorseSpendVerdict::PendingImpulse`] on exceedance or updating the
    ///   integer EWMA on [`MorseSpendVerdict::Nominal`].
    pub fn evaluate(&mut self, spend_units: i64, pre_authorized: bool) -> MorseSpendVerdict {
        if !self.initialized {
            self.initialized = true;
            self.last_accepted = spend_units;
            self.pending_value = None;
            self.status = MorseSpendStatus::Nominal;
            if pre_authorized {
                return MorseSpendVerdict::PreAuthorized { value: spend_units };
            }
            return MorseSpendVerdict::Nominal {
                value: spend_units,
                ewma_abs_delta: self.ewma_abs_delta,
            };
        }

        if pre_authorized {
            let abs_delta = (i128::from(spend_units) - i128::from(self.last_accepted)).abs();
            self.pending_value = None;
            self.last_accepted = spend_units;
            self.status = MorseSpendStatus::Nominal;
            self.update_ewma(abs_delta);
            return MorseSpendVerdict::PreAuthorized { value: spend_units };
        }

        let effective_ewma = i128::from(
            self.ewma_abs_delta
                .max(self.config.min_baseline_delta.max(1)),
        );
        let ratio = i128::from(self.config.chi2_integer_ratio.max(1));
        let threshold_delta = ratio.saturating_mul(effective_ewma);

        if let Some(pending_v) = self.pending_value.take() {
            let s_prev = self.last_accepted;
            let s_curr = pending_v;
            let s_next = spend_units;

            let delta_minus = i128::from(s_curr) - i128::from(s_prev);
            let i_morse = discrete_morse_product_i128(s_prev, s_curr, s_next);
            let return_diff = (i128::from(s_next) - i128::from(s_prev)).abs();
            let step_diff = (i128::from(s_next) - i128::from(s_curr)).abs();
            let same_dir =
                (i128::from(s_next) - i128::from(s_prev)).saturating_mul(delta_minus) > 0;

            if i_morse > 0
                && return_diff <= threshold_delta
                && (!same_dir || return_diff < step_diff)
            {
                // Strict local extremum returning within threshold of pre-impulse baseline.
                self.status = MorseSpendStatus::ImpulseRejected;
                self.total_rejected_impulses = self.total_rejected_impulses.saturating_add(1);
                self.last_accepted = s_next;
                self.update_ewma(return_diff);
                return MorseSpendVerdict::ImpulseRejected {
                    i_morse,
                    rejected_value: s_curr,
                    recovered_value: s_next,
                };
            }

            if same_dir && step_diff <= threshold_delta && step_diff <= return_diff {
                // Sustained step plateau or bounded confirmation in the impulse direction.
                self.status = MorseSpendStatus::StepConfirmed;
                self.total_confirmed_steps = self.total_confirmed_steps.saturating_add(1);
                self.last_accepted = s_next;
                self.update_ewma(return_diff);
                return MorseSpendVerdict::StepConfirmed {
                    i_morse,
                    confirmed_value: s_next,
                };
            }

            if return_diff > threshold_delta {
                // Unconfirmed bipolar flip or escalating jump: re-arm PendingImpulse on `s_next`
                // while holding `last_accepted = s_prev` unchanged.
                self.pending_value = Some(s_next);
                self.status = MorseSpendStatus::PendingImpulse;
                return MorseSpendVerdict::PendingImpulse {
                    proposed: s_next,
                    baseline: s_prev,
                    threshold_delta,
                };
            }

            // Within nominal threshold of `s_prev`.
            self.status = MorseSpendStatus::Nominal;
            self.last_accepted = s_next;
            self.update_ewma(return_diff);
            return MorseSpendVerdict::Nominal {
                value: s_next,
                ewma_abs_delta: self.ewma_abs_delta,
            };
        }

        let abs_delta = (i128::from(spend_units) - i128::from(self.last_accepted)).abs();

        if abs_delta > threshold_delta {
            self.pending_value = Some(spend_units);
            self.status = MorseSpendStatus::PendingImpulse;
            MorseSpendVerdict::PendingImpulse {
                proposed: spend_units,
                baseline: self.last_accepted,
                threshold_delta,
            }
        } else {
            self.last_accepted = spend_units;
            self.status = MorseSpendStatus::Nominal;
            self.update_ewma(abs_delta);
            MorseSpendVerdict::Nominal {
                value: spend_units,
                ewma_abs_delta: self.ewma_abs_delta,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Multi-Scale Chiral Dyadic Besov Banach Guard (Invariant I7 v2)
// ---------------------------------------------------------------------------

/// Fixed ring-buffer capacity of recent 64-bit fingerprint tags tracked by
/// [`DyadicBanachGuard`] (zero heap allocation; catches `k >= 5` and quasi-periodic revisits).
pub const DYADIC_FP_RING_CAPACITY: usize = 16;

/// Default base Q12 kinematic viscosity (`16 / 4096 = 0.39%` on shell 0, `12.5%` on shells 5..8).
pub const DEFAULT_DYADIC_NU_BASE_Q12: u16 = 16;

/// Default Besov `B^0_{infty, 1}` surge viscosity activation collar (`8.0` in Q16.16).
pub const DEFAULT_DYADIC_BESOV_CAP: u64 = 524_288;

/// Default Besov `B^0_{infty, 1}` spend surge deferral cap (`4.0` in Q16.16).
pub const DEFAULT_DYADIC_SPEND_BANACH_CAP: u64 = 262_144;

/// Default high-`k` heterochiral enstrophy (`u_minus[4..8]`) quarantine collar (`2.0` in Q16.16).
pub const DEFAULT_DYADIC_THRASH_ENSTROPHY_COLLAR: u64 = 131_072;

/// Default bit-shift mapping spend cents into Q16.16 homochiral amplitude (`1024 cents == 1.0`).
pub const DEFAULT_DYADIC_SPEND_SCALE_SHIFT: u8 = 6;

/// Default heterochiral Q16.16 revisit impulse injected into high-`k` shells `u_minus[5..8]`.
pub const DEFAULT_DYADIC_REVISIT_IMPULSE_Q16: i32 = 24_576;

/// Default toroidal winding increment `p` on `T^2` per step (Fibonacci coprime pair).
pub const DEFAULT_DYADIC_WINDING_P: u16 = 1_597;

/// Default poloidal winding increment `q` on `T^2` per step (Fibonacci coprime pair).
pub const DEFAULT_DYADIC_WINDING_Q: u16 = 2_584;

const fn default_dyadic_nu_base_q12() -> u16 {
    DEFAULT_DYADIC_NU_BASE_Q12
}

const fn default_dyadic_besov_cap() -> u64 {
    DEFAULT_DYADIC_BESOV_CAP
}

const fn default_dyadic_spend_banach_cap() -> u64 {
    DEFAULT_DYADIC_SPEND_BANACH_CAP
}

const fn default_dyadic_thrash_enstrophy_collar() -> u64 {
    DEFAULT_DYADIC_THRASH_ENSTROPHY_COLLAR
}

const fn default_dyadic_spend_scale_shift() -> u8 {
    DEFAULT_DYADIC_SPEND_SCALE_SHIFT
}

const fn default_dyadic_revisit_impulse_q16() -> i32 {
    DEFAULT_DYADIC_REVISIT_IMPULSE_Q16
}

const fn default_dyadic_winding_p() -> u16 {
    DEFAULT_DYADIC_WINDING_P
}

const fn default_dyadic_winding_q() -> u16 {
    DEFAULT_DYADIC_WINDING_Q
}

/// Fold a 32-byte BLAKE3 [`Cid`] into a compact 64-bit tag via fixed-width XOR/rotate lanes.
#[inline]
#[must_use]
const fn fold_cid_u64(cid: &Cid) -> u64 {
    let b = &cid.0;
    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    w0 ^ w1.rotate_left(13) ^ w2.rotate_left(29) ^ w3.rotate_left(47)
}

/// Compute a deterministic, zero-allocation 64-bit digest tag from an [`InvocationFingerprint`]'s
/// BLAKE3 `tool_cid`, `args_cid`, and optional `state_progress_digest`.
#[inline]
#[must_use]
pub const fn fingerprint_tag_u64(fp: &InvocationFingerprint) -> u64 {
    let base = fold_cid_u64(&fp.tool_cid) ^ fold_cid_u64(&fp.args_cid).rotate_left(17);
    match fp.state_progress_digest {
        Some(ref prog) => base ^ fold_cid_u64(prog).rotate_left(37) ^ 0x9E37_79B9_7F4A_7C15,
        None => base,
    }
}

/// Saturating shift-scale of a non-negative `u128` spend magnitude into `[0, max_out]`.
#[inline]
#[must_use]
const fn saturating_scale_u128_to_i32(val: u128, shift: u8, max_out: i32) -> i32 {
    let sh = if shift > 16 { 16 } else { shift };
    let shifted = val.saturating_mul(1u128 << sh);
    let cap = max_out as u128;
    if shifted > cap {
        max_out
    } else {
        shifted as i32
    }
}

/// Declarative configuration for [`DyadicBanachGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DyadicBanachConfig {
    /// Base Q12 kinematic viscosity (`0..=4096`; default `16`).
    #[serde(default = "default_dyadic_nu_base_q12")]
    pub nu_base_q12: u16,
    /// Discrete Besov `B^0_{infty, 1}` surge viscosity activation collar (default `524_288`).
    #[serde(default = "default_dyadic_besov_cap")]
    pub besov_cap: u64,
    /// Multi-scale Besov `B^0_{infty, 1}` spend surge deferral threshold (default `262_144`).
    #[serde(default = "default_dyadic_spend_banach_cap")]
    pub spend_banach_cap: u64,
    /// High-`k` heterochiral enstrophy (`u_minus[4..8]`) quarantine collar (default `131_072`).
    #[serde(default = "default_dyadic_thrash_enstrophy_collar")]
    pub thrash_enstrophy_collar: u64,
    /// Bit-shift mapping integer spend cents to Q16.16 homochiral shell amplitude
    /// (clamped to `0..=16`; default `6`).
    #[serde(default = "default_dyadic_spend_scale_shift")]
    pub spend_scale_shift: u8,
    /// Heterochiral Q16.16 impulse injected into high-`k` shells `u_minus[5..8]` per zero-sink
    /// fingerprint revisit (clamped to `1..=i32::MAX / 8`; default `24_576`).
    #[serde(default = "default_dyadic_revisit_impulse_q16")]
    pub revisit_impulse_q16: i32,
    /// Toroidal winding increment `p` on `T^2` per step (default `1_597`).
    #[serde(default = "default_dyadic_winding_p")]
    pub winding_p: u16,
    /// Poloidal winding increment `q` on `T^2` per step (default `2_584`).
    #[serde(default = "default_dyadic_winding_q")]
    pub winding_q: u16,
}

impl Default for DyadicBanachConfig {
    fn default() -> Self {
        Self {
            nu_base_q12: DEFAULT_DYADIC_NU_BASE_Q12,
            besov_cap: DEFAULT_DYADIC_BESOV_CAP,
            spend_banach_cap: DEFAULT_DYADIC_SPEND_BANACH_CAP,
            thrash_enstrophy_collar: DEFAULT_DYADIC_THRASH_ENSTROPHY_COLLAR,
            spend_scale_shift: DEFAULT_DYADIC_SPEND_SCALE_SHIFT,
            revisit_impulse_q16: DEFAULT_DYADIC_REVISIT_IMPULSE_Q16,
            winding_p: DEFAULT_DYADIC_WINDING_P,
            winding_q: DEFAULT_DYADIC_WINDING_Q,
        }
    }
}

/// Deterministic verdict returned by [`DyadicBanachGuard::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DyadicBanachVerdict {
    /// Call lies within both the multi-scale Besov spend envelope and the high-`k`
    /// heterochiral continuity collar.
    Nominal { besov_peak: u64, chirality_q16: i64 },
    /// Spend call was explicitly pre-authorized by policy; accepted without Besov deferral.
    PreAuthorized { besov_peak: u64, chirality_q16: i64 },
    /// Multi-scale Besov `B^0_{infty, 1}` norm exceeded `spend_banach_cap` without
    /// policy pre-authorization (catches slow baseline bleed + multi-step staircases).
    SpendSurgeDeferred {
        besov_peak: u64,
        spend_banach_cap: u64,
    },
    /// High-`k` heterochiral enstrophy (`u_minus[4..8]`) exceeded `thrash_enstrophy_collar`
    /// and dominated homochiral norm (catches `k >= 5` and quasi-periodic zero-sink loops).
    QuasiPeriodicThrashQuarantined {
        heterochiral_enstrophy: u64,
        thrash_collar: u64,
    },
}

/// Zero-heap, pure-integer Invariant I7 multi-scale chiral dyadic Besov Banach guard.
///
/// Couples an 8-shell [`ChiralDyadicCell64`] and [`HelicalPhaseT2`] oscillator with a fixed
/// 16-slot compact BLAKE3 fingerprint tag ring:
/// - Zero-sink (`!mutates_world`) revisits inject heterochiral energy into high-`k` shells
///   `u_minus[5..8]`, quarantining `k >= 5` and quasi-periodic/permuted churn loops while
///   allowing novel or progressing read-only streams cleanly.
/// - Productive spend calls inject checked spend and delta energy across low-`k` homochiral
///   shells `u_plus[0..4]`, deferring slow baseline bleeds and multi-step spend staircases
///   whose single-tick jumps stay below [`IntegerMorseSpendGate`].
/// - Denials are strictly fail-closed and leave internal state unmutated so retries remain
///   blocked while novel, progressing, or pre-authorized calls recover cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyadicBanachGuard {
    config: DyadicBanachConfig,
    cell: ChiralDyadicCell64,
    phase: HelicalPhaseT2,
    recent_tags: [u64; DYADIC_FP_RING_CAPACITY],
    ring_len: usize,
    ring_head: usize,
    has_spend_baseline: bool,
    last_spend_cents: i64,
}

impl DyadicBanachGuard {
    /// Construct a fresh [`DyadicBanachGuard`] governed by `config`.
    #[must_use]
    pub const fn new(config: DyadicBanachConfig) -> Self {
        Self {
            config,
            cell: ChiralDyadicCell64::ZERO,
            phase: HelicalPhaseT2::ZERO,
            recent_tags: [0u64; DYADIC_FP_RING_CAPACITY],
            ring_len: 0,
            ring_head: 0,
            has_spend_baseline: false,
            last_spend_cents: 0,
        }
    }

    /// Construct a [`DyadicBanachGuard`] from an explicit pre-state for inductive Kani CBMC
    /// verification without unrolling redundant zero-energy setup steps.
    #[cfg(kani)]
    #[must_use]
    pub(crate) const fn from_parts_for_kani(
        config: DyadicBanachConfig,
        cell: ChiralDyadicCell64,
        phase: HelicalPhaseT2,
        recent_tags: [u64; DYADIC_FP_RING_CAPACITY],
        ring_len: usize,
        has_spend_baseline: bool,
        last_spend_cents: i64,
    ) -> Self {
        Self {
            config,
            cell,
            phase,
            recent_tags,
            ring_len,
            ring_head: 0,
            has_spend_baseline,
            last_spend_cents,
        }
    }

    /// Active [`DyadicBanachConfig`].
    #[must_use]
    pub const fn config(&self) -> DyadicBanachConfig {
        self.config
    }

    /// Borrow the underlying 64-byte-aligned [`ChiralDyadicCell64`].
    #[must_use]
    pub const fn cell(&self) -> &ChiralDyadicCell64 {
        &self.cell
    }

    /// Current [`HelicalPhaseT2`] phase state on `T^2`.
    #[must_use]
    pub const fn phase(&self) -> HelicalPhaseT2 {
        self.phase
    }

    /// Number of zero-sink fingerprint tags currently retained in the bounded ring (`<= 16`).
    #[must_use]
    pub const fn ring_len(&self) -> usize {
        self.ring_len
    }

    /// Current discrete Besov `B^0_{infty, 1}` peak norm projected as non-negative `i64`
    /// for `AppPolicyContext.besov_peak_q16`.
    #[must_use]
    pub fn besov_peak_q16(&self) -> i64 {
        let peak = self.cell.besov_peak_norm(0);
        if peak > i64::MAX as u64 {
            i64::MAX
        } else {
            peak as i64
        }
    }

    /// Current signed cascade chirality index in Q16.16 (`[-65536, +65536]`) for
    /// `AppPolicyContext.cascade_chirality_q16`.
    #[must_use]
    pub const fn cascade_chirality_q16(&self) -> i64 {
        self.cell.chirality_index_q16()
    }

    #[inline]
    fn count_tag_matches(&self, tag: u64) -> usize {
        let limit = self.ring_len.min(DYADIC_FP_RING_CAPACITY);
        let mut matches = 0usize;
        let mut i = 0usize;
        while i < limit {
            if self.recent_tags[i] == tag {
                matches += 1;
            }
            i += 1;
        }
        matches
    }

    #[inline]
    fn push_tag(&mut self, tag: u64) {
        if self.ring_len < DYADIC_FP_RING_CAPACITY {
            self.recent_tags[self.ring_len] = tag;
            self.ring_len += 1;
        } else {
            self.recent_tags[self.ring_head] = tag;
            self.ring_head = (self.ring_head + 1) % DYADIC_FP_RING_CAPACITY;
        }
    }

    /// Evaluate an invocation fingerprint and spend amount through the chiral dyadic cascade.
    ///
    /// Commits the stepped cell, helical phase, and recent fingerprint ring into `self` iff
    /// the verdict is [`DyadicBanachVerdict::Nominal`] or [`DyadicBanachVerdict::PreAuthorized`].
    /// On [`DyadicBanachVerdict::SpendSurgeDeferred`] or
    /// [`DyadicBanachVerdict::QuasiPeriodicThrashQuarantined`], `self` is left unchanged.
    pub fn evaluate(
        &mut self,
        fp: InvocationFingerprint,
        spend_cents: i64,
        pre_authorized: bool,
    ) -> DyadicBanachVerdict {
        let mut next = self.clone();
        let tag = fingerprint_tag_u64(&fp);
        let tag_bytes = tag.to_le_bytes();

        let is_zero_sink = !fp.mutates_world && spend_cents <= 0;
        if is_zero_sink {
            let revisit_matches = next.count_tag_matches(tag);
            next.phase.perturb_from_bytes(&tag_bytes);
            next.phase
                .step_winding(self.config.winding_p, self.config.winding_q);

            let is_revisit = revisit_matches > 0;
            if is_revisit {
                let base_imp = self.config.revisit_impulse_q16.clamp(1, i32::MAX / 8);
                let mult = revisit_matches.min(4) as i32;
                let imp = base_imp.saturating_mul(mult);
                next.cell.inject_heterochiral(5, imp);
                next.cell.inject_heterochiral(6, imp);
                next.cell.inject_heterochiral(7, imp);
            }

            let pre_step_peak = next.cell.besov_peak_norm(0);
            let pre_step_het = next.cell.heterochiral_norm(4, DYADIC_SHELLS);
            let pre_step_hom = next.cell.homochiral_norm(0, DYADIC_SHELLS);

            next.cell.step(
                self.config.nu_base_q12,
                self.config.besov_cap,
                next.phase.pitch_q12(),
            );

            let post_het = next.cell.heterochiral_norm(4, DYADIC_SHELLS);
            let post_hom = next.cell.homochiral_norm(0, DYADIC_SHELLS);
            let (het_eval, hom_eval) =
                if is_revisit && post_het < pre_step_het && pre_step_peak > self.config.besov_cap {
                    (pre_step_het, pre_step_hom)
                } else {
                    (post_het, post_hom)
                };

            if het_eval > self.config.thrash_enstrophy_collar && het_eval > hom_eval {
                return DyadicBanachVerdict::QuasiPeriodicThrashQuarantined {
                    heterochiral_enstrophy: het_eval,
                    thrash_collar: self.config.thrash_enstrophy_collar,
                };
            }

            next.push_tag(tag);
            let besov_peak = next.cell.besov_peak_norm(0);
            let chirality_q16 = next.cell.chirality_index_q16();
            *self = next;
            return DyadicBanachVerdict::Nominal {
                besov_peak,
                chirality_q16,
            };
        }

        // Productive spend or world-mutating call (nonzero causal sink sigma > 0).
        next.phase.perturb_from_bytes(&tag_bytes);
        next.phase
            .step_winding(self.config.winding_p, self.config.winding_q);

        if spend_cents > 0 {
            let spend_u128 = spend_cents as u128;
            let delta_u128 = if next.has_spend_baseline {
                (i128::from(spend_cents) - i128::from(next.last_spend_cents)).unsigned_abs()
            } else {
                spend_u128
            };
            let max_shell_amp = i32::MAX / 4;
            let spend_q16 = saturating_scale_u128_to_i32(
                spend_u128,
                self.config.spend_scale_shift,
                max_shell_amp,
            );
            let delta_q16 = saturating_scale_u128_to_i32(
                delta_u128,
                self.config.spend_scale_shift,
                max_shell_amp,
            );

            let s0 = (spend_q16.saturating_add(1)) >> 1;
            let s1 = spend_q16 >> 2;
            let s2 = (spend_q16 >> 2).saturating_add(delta_q16 >> 2);
            let s3 = delta_q16 >> 1;

            next.cell.inject_homochiral(0, s0);
            next.cell.inject_homochiral(1, s1);
            next.cell.inject_homochiral(2, s2);
            next.cell.inject_homochiral(3, s3);

            next.last_spend_cents = spend_cents;
            next.has_spend_baseline = true;
        }

        let pre_step_peak = next.cell.besov_peak_norm(0);
        next.cell.step(
            self.config.nu_base_q12,
            self.config.besov_cap,
            next.phase.pitch_q12(),
        );
        let post_step_peak = next.cell.besov_peak_norm(0);
        let chirality_q16 = next.cell.chirality_index_q16();

        if spend_cents > 0 && pre_authorized {
            next.ring_len = 0;
            next.ring_head = 0;
            *self = next;
            return DyadicBanachVerdict::PreAuthorized {
                besov_peak: post_step_peak,
                chirality_q16,
            };
        }

        let peak_eval = if spend_cents > 0 {
            post_step_peak.max(pre_step_peak)
        } else {
            post_step_peak
        };

        if spend_cents > 0 && peak_eval > self.config.spend_banach_cap {
            return DyadicBanachVerdict::SpendSurgeDeferred {
                besov_peak: peak_eval,
                spend_banach_cap: self.config.spend_banach_cap,
            };
        }

        // Committed causal progress resets the zero-sink revisit ring.
        next.ring_len = 0;
        next.ring_head = 0;
        *self = next;
        DyadicBanachVerdict::Nominal {
            besov_peak: post_step_peak,
            chirality_q16,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(tool: &str, args: &str, mutates_world: bool) -> InvocationFingerprint {
        InvocationFingerprint::new(
            tool_name_cid("srv", tool),
            blake3_cid(b"test-args", args.as_bytes()),
            mutates_world,
        )
    }

    fn fp_progress(
        tool: &str,
        args: &str,
        progress: Option<&str>,
        mutates_world: bool,
    ) -> InvocationFingerprint {
        InvocationFingerprint::with_progress(
            tool_name_cid("srv", tool),
            blake3_cid(b"test-args", args.as_bytes()),
            progress.map(|p| blake3_cid(b"test-progress", p.as_bytes())),
            mutates_world,
        )
    }

    #[test]
    fn cyclic_thrash_detects_period_1_zero_sink() {
        let mut det = CyclicThrashDetector::new(2);
        let a = fp("read_status", "{}", false);
        assert_eq!(det.observe(a), ContinuityVerdict::CausalProgress);
        assert_eq!(det.observe(a), ContinuityVerdict::CausalProgress);
        // 3rd consecutive identical zero-sink call completes 2 repeats (3 cycles).
        assert_eq!(
            det.observe(a),
            ContinuityVerdict::CyclicThrash {
                period_k: 1,
                cycle_count: 3,
            }
        );
        // Ring remains unpolluted so repeated retries stay quarantined.
        assert_eq!(det.len(), 2);
        assert_eq!(
            det.observe(a),
            ContinuityVerdict::CyclicThrash {
                period_k: 1,
                cycle_count: 3,
            }
        );
        // Changing arguments breaks the loop and recovers immediately.
        let a_next = fp("read_status", "{\"cursor\":2}", false);
        assert_eq!(det.observe(a_next), ContinuityVerdict::CausalProgress);
        assert_eq!(det.len(), 3);
    }

    #[test]
    fn cyclic_thrash_detects_period_2_3_4_loops() {
        // Period k = 2: A -> B -> A -> B -> A -> B
        let a = fp("tool_a", "1", false);
        let b = fp("tool_b", "2", false);
        let c = fp("tool_c", "3", false);
        let d = fp("tool_d", "4", false);

        let mut det2 = CyclicThrashDetector::new(2);
        for &x in &[a, b, a, b, a] {
            assert_eq!(det2.observe(x), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(
            det2.observe(b),
            ContinuityVerdict::CyclicThrash {
                period_k: 2,
                cycle_count: 3,
            }
        );

        // Period k = 3: (A, B, C) x 3
        let mut det3 = CyclicThrashDetector::new(2);
        for &x in &[a, b, c, a, b, c, a, b] {
            assert_eq!(det3.observe(x), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(
            det3.observe(c),
            ContinuityVerdict::CyclicThrash {
                period_k: 3,
                cycle_count: 3,
            }
        );

        // Period k = 4: (A, B, C, D) x 3 (12 invocations <= CONTINUITY_RING_CAPACITY = 16)
        let mut det4 = CyclicThrashDetector::new(2);
        for &x in &[a, b, c, d, a, b, c, d, a, b, c] {
            assert_eq!(det4.observe(x), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(
            det4.observe(d),
            ContinuityVerdict::CyclicThrash {
                period_k: 4,
                cycle_count: 3,
            }
        );
    }

    #[test]
    fn cyclic_thrash_allows_causal_progress_via_world_mutation_or_state_digest() {
        let mut det = CyclicThrashDetector::new(2);
        let write_a = fp("write_ledger", "{\"v\":1}", true);
        // World-mutating calls carry nonzero causal sink (sigma > 0): never thrash-quarantined.
        for _ in 0..8 {
            assert_eq!(det.observe(write_a), ContinuityVerdict::CausalProgress);
        }

        // Interleaving a mutating call resets a read-only A -> B cycle.
        let mut det_mix = CyclicThrashDetector::new(2);
        let r_a = fp("read_a", "{}", false);
        let r_b = fp("read_b", "{}", false);
        assert_eq!(det_mix.observe(r_a), ContinuityVerdict::CausalProgress);
        assert_eq!(det_mix.observe(r_b), ContinuityVerdict::CausalProgress);
        assert_eq!(det_mix.observe(write_a), ContinuityVerdict::CausalProgress);
        assert_eq!(det_mix.observe(r_a), ContinuityVerdict::CausalProgress);
        assert_eq!(det_mix.observe(r_b), ContinuityVerdict::CausalProgress);

        // Progressing state_progress_digest prevents quarantine on repeated read-only polls.
        let mut det_prog = CyclicThrashDetector::new(2);
        for step in 0..6 {
            let p = format!("epoch-{step}");
            let call = fp_progress("poll_job", "{\"id\":7}", Some(&p), false);
            assert_eq!(det_prog.observe(call), ContinuityVerdict::CausalProgress);
        }

        // Stalled state_progress_digest (identical digest across calls) IS quarantined.
        let mut det_stalled = CyclicThrashDetector::new(2);
        let stalled = fp_progress("poll_job", "{\"id\":7}", Some("epoch-stuck"), false);
        assert_eq!(
            det_stalled.observe(stalled),
            ContinuityVerdict::CausalProgress
        );
        assert_eq!(
            det_stalled.observe(stalled),
            ContinuityVerdict::CausalProgress
        );
        assert_eq!(
            det_stalled.observe(stalled),
            ContinuityVerdict::CyclicThrash {
                period_k: 1,
                cycle_count: 3,
            }
        );
    }

    #[test]
    fn cyclic_thrash_handles_full_ring_wraparound_and_disabled_mode() {
        // min_repeats == 0 disables detection completely.
        let mut disabled = CyclicThrashDetector::new(0);
        let a = fp("ping", "{}", false);
        for _ in 0..20 {
            assert_eq!(disabled.observe(a), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(disabled.len(), CONTINUITY_RING_CAPACITY);

        // Fill ring completely with unique calls, then start a k=4 loop across wraparound.
        let mut det = CyclicThrashDetector::new(2);
        for i in 0..CONTINUITY_RING_CAPACITY {
            let uniq = fp("init", &format!("arg-{i}"), false);
            assert_eq!(det.observe(uniq), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(det.len(), CONTINUITY_RING_CAPACITY);

        let m0 = fp("m0", "x", false);
        let m1 = fp("m1", "x", false);
        let m2 = fp("m2", "x", false);
        let m3 = fp("m3", "x", false);
        for &x in &[m0, m1, m2, m3, m0, m1, m2, m3, m0, m1, m2] {
            assert_eq!(det.observe(x), ContinuityVerdict::CausalProgress);
        }
        assert_eq!(det.len(), CONTINUITY_RING_CAPACITY);
        assert_eq!(
            det.observe(m3),
            ContinuityVerdict::CyclicThrash {
                period_k: 4,
                cycle_count: 3,
            }
        );
    }

    #[test]
    fn morse_spend_gate_rejects_isolated_spike_and_confirms_step_change() {
        let cfg = MorseSpendGateConfig {
            chi2_integer_ratio: 4,
            min_baseline_delta: 100,
            ewma_shift: 3,
            enforce_pending_hold: true,
            initial_baseline_spend: None,
        };
        let mut gate = IntegerMorseSpendGate::new(cfg);

        // Nominal steady baseline around 100 cents.
        assert!(matches!(
            gate.evaluate(100, false),
            MorseSpendVerdict::Nominal { value: 100, .. }
        ));
        assert!(matches!(
            gate.evaluate(120, false),
            MorseSpendVerdict::Nominal { value: 120, .. }
        ));
        assert!(matches!(
            gate.evaluate(110, false),
            MorseSpendVerdict::Nominal { value: 110, .. }
        ));

        // Sudden un-authorized spike to 50_000 enters 1-call PendingImpulse hold.
        let pending = gate.evaluate(50_000, false);
        assert!(matches!(
            pending,
            MorseSpendVerdict::PendingImpulse {
                proposed: 50_000,
                baseline: 110,
                ..
            }
        ));
        assert!(gate.is_pending());
        assert_eq!(gate.status(), MorseSpendStatus::PendingImpulse);

        // Next call returns to 115 -> strict Morse extremum (I_Morse > 0) rejects the spike.
        let resolved = gate.evaluate(115, false);
        match resolved {
            MorseSpendVerdict::ImpulseRejected {
                i_morse,
                rejected_value,
                recovered_value,
            } => {
                assert!(i_morse > 0);
                assert_eq!(rejected_value, 50_000);
                assert_eq!(recovered_value, 115);
            }
            other => panic!("expected ImpulseRejected, got {other:?}"),
        }
        assert!(!gate.is_pending());
        assert_eq!(gate.total_rejected_impulses(), 1);
        assert_eq!(gate.last_accepted(), Some(115));

        // Sustained step change: 115 -> 25_000 (PendingImpulse) -> 25_000 (StepConfirmed).
        assert!(matches!(
            gate.evaluate(25_000, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: 25_000,
                ..
            }
        ));
        match gate.evaluate(25_000, false) {
            MorseSpendVerdict::StepConfirmed {
                i_morse,
                confirmed_value,
            } => {
                assert_eq!(i_morse, 0);
                assert_eq!(confirmed_value, 25_000);
            }
            other => panic!("expected StepConfirmed, got {other:?}"),
        }
        assert_eq!(gate.total_confirmed_steps(), 1);
        assert_eq!(gate.last_accepted(), Some(25_000));

        // Policy pre-authorized large jump bypasses PendingImpulse immediately.
        assert_eq!(
            gate.evaluate(1_000_000, true),
            MorseSpendVerdict::PreAuthorized { value: 1_000_000 }
        );
        assert!(!gate.is_pending());
        assert_eq!(gate.last_accepted(), Some(1_000_000));
    }

    #[test]
    fn morse_spend_gate_i128_intermediates_never_overflow_at_i64_extremes() {
        // Extreme i64::MIN / i64::MAX spike & trough tests.
        let p_peak = discrete_morse_product_i128(i64::MIN, i64::MAX, i64::MIN);
        assert!(p_peak > 0);
        assert!(is_strict_morse_extremum(i64::MIN, i64::MAX, i64::MIN));

        let p_trough = discrete_morse_product_i128(i64::MAX, i64::MIN, i64::MAX);
        assert!(p_trough > 0);
        assert!(is_strict_morse_extremum(i64::MAX, i64::MIN, i64::MAX));

        let p_mono = discrete_morse_product_i128(i64::MIN, 0, i64::MAX);
        assert!(p_mono < 0);
        assert!(!is_strict_morse_extremum(i64::MIN, 0, i64::MAX));

        let mut gate = IntegerMorseSpendGate::new(MorseSpendGateConfig {
            chi2_integer_ratio: u32::MAX,
            min_baseline_delta: 1,
            ewma_shift: 1,
            enforce_pending_hold: true,
            initial_baseline_spend: Some(0),
        });
        // i64::MAX > u32::MAX * 1 -> PendingImpulse, no overflow.
        assert!(matches!(
            gate.evaluate(i64::MAX, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: i64::MAX,
                baseline: 0,
                ..
            }
        ));
        // Bipolar flip to i64::MIN exceeds threshold from baseline 0 -> re-arms PendingImpulse, no overflow.
        assert!(matches!(
            gate.evaluate(i64::MIN, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: i64::MIN,
                baseline: 0,
                ..
            }
        ));
        assert_eq!(gate.last_accepted(), Some(0));
        // Returning to baseline 0 resolves ImpulseRejected cleanly with no overflow.
        assert!(matches!(
            gate.evaluate(0, false),
            MorseSpendVerdict::ImpulseRejected {
                rejected_value: i64::MIN,
                recovered_value: 0,
                ..
            }
        ));
    }

    #[test]
    fn morse_spend_gate_blocks_bipolar_and_prime_then_mega_spike_bypasses() {
        // Repro A (bipolar glitch): baseline 1_000 (threshold = 400) -> 100 -> 1_000_000.
        let mut gate_bipolar = IntegerMorseSpendGate::new(MorseSpendGateConfig {
            chi2_integer_ratio: 4,
            min_baseline_delta: 100,
            ewma_shift: 3,
            enforce_pending_hold: true,
            initial_baseline_spend: Some(1_000),
        });
        assert!(matches!(
            gate_bipolar.evaluate(100, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: 100,
                baseline: 1_000,
                ..
            }
        ));
        // Opposite-direction mega-spike MUST NOT resolve as ImpulseRejected; must re-arm PendingImpulse.
        assert!(matches!(
            gate_bipolar.evaluate(1_000_000, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: 1_000_000,
                baseline: 1_000,
                ..
            }
        ));
        assert_eq!(gate_bipolar.last_accepted(), Some(1_000));
        assert_eq!(gate_bipolar.pending_value(), Some(1_000_000));
        // Returning within threshold of baseline 1_000 rejects the unconfirmed 1_000_000 impulse.
        assert!(matches!(
            gate_bipolar.evaluate(1_050, false),
            MorseSpendVerdict::ImpulseRejected {
                rejected_value: 1_000_000,
                recovered_value: 1_050,
                ..
            }
        ));

        // Repro B (prime-then-mega-spike): baseline 100 (threshold = 400) -> 600 -> 1_000_000.
        let mut gate_escalate = IntegerMorseSpendGate::new(MorseSpendGateConfig {
            chi2_integer_ratio: 4,
            min_baseline_delta: 100,
            ewma_shift: 3,
            enforce_pending_hold: true,
            initial_baseline_spend: Some(100),
        });
        assert!(matches!(
            gate_escalate.evaluate(600, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: 600,
                baseline: 100,
                ..
            }
        ));
        // Escalating jump (`step_diff = 999_400 > 400`) MUST NOT confirm StepConfirmed; must re-arm.
        assert!(matches!(
            gate_escalate.evaluate(1_000_000, false),
            MorseSpendVerdict::PendingImpulse {
                proposed: 1_000_000,
                baseline: 100,
                ..
            }
        ));
        assert_eq!(gate_escalate.last_accepted(), Some(100));
        assert_eq!(gate_escalate.pending_value(), Some(1_000_000));
        // Only a second call within threshold of 1_000_000 confirms the sustained step.
        assert!(matches!(
            gate_escalate.evaluate(1_000_000, false),
            MorseSpendVerdict::StepConfirmed {
                confirmed_value: 1_000_000,
                ..
            }
        ));
    }

    #[test]
    fn dyadic_banach_guard_quarantines_k5_and_quasi_periodic_revisits_while_allowing_progressing_reads()
     {
        let mut guard = DyadicBanachGuard::new(DyadicBanachConfig::default());

        // 1. 40 distinct progressing read-only calls stay strictly Nominal with zero heterochiral energy.
        for step in 0..40u32 {
            let p = format!("cursor-{step}");
            let call = fp_progress("poll_feed", "{\"stream\":1}", Some(&p), false);
            assert!(matches!(
                guard.evaluate(call, 0, false),
                DyadicBanachVerdict::Nominal { besov_peak: 0, .. }
            ));
        }
        assert_eq!(guard.ring_len(), DYADIC_FP_RING_CAPACITY);
        assert_eq!(guard.cell().heterochiral_norm(4, DYADIC_SHELLS), 0);

        // 2. Period k = 5 zero-sink loop (invisible to CyclicThrashDetector which checks k <= 4).
        let mut det4 = CyclicThrashDetector::new(2);
        let mut guard_k5 = DyadicBanachGuard::new(DyadicBanachConfig::default());
        let ring5: Vec<InvocationFingerprint> = (0..5)
            .map(|i| fp("read_slot", &format!("slot-{i}"), false))
            .collect();
        let mut quarantined_at = None;
        for step in 0..15usize {
            let call = ring5[step % 5];
            // Classic k <= 4 detector never triggers on k = 5.
            assert_eq!(det4.observe(call), ContinuityVerdict::CausalProgress);
            match guard_k5.evaluate(call, 0, false) {
                DyadicBanachVerdict::Nominal { .. } => {}
                DyadicBanachVerdict::QuasiPeriodicThrashQuarantined {
                    heterochiral_enstrophy,
                    thrash_collar,
                } => {
                    assert!(heterochiral_enstrophy > thrash_collar);
                    quarantined_at = Some(step);
                    break;
                }
                other => panic!("unexpected verdict on k=5 zero-sink loop: {other:?}"),
            }
        }
        assert!(
            quarantined_at.is_some(),
            "k=5 zero-sink loop must trigger QuasiPeriodicThrashQuarantined"
        );
        // Fail-closed: state is unpolluted on quarantine, so retrying remains quarantined while
        // a novel progressing read-only call recovers immediately.
        let snapshot_before = guard_k5.clone();
        assert!(matches!(
            guard_k5.evaluate(ring5[quarantined_at.unwrap() % 5], 0, false),
            DyadicBanachVerdict::QuasiPeriodicThrashQuarantined { .. }
        ));
        assert_eq!(guard_k5, snapshot_before);
        let novel = fp_progress("read_slot", "slot-0", Some("fresh-epoch"), false);
        assert!(matches!(
            guard_k5.evaluate(novel, 0, false),
            DyadicBanachVerdict::Nominal { .. }
        ));

        // 3. Irrational / permuted quasi-periodic schedule over 7 read-only states.
        let mut guard_perm = DyadicBanachGuard::new(DyadicBanachConfig::default());
        let states: Vec<InvocationFingerprint> = (0..7)
            .map(|i| fp("read_view", &format!("v-{i}"), false))
            .collect();
        let schedule = [0, 1, 2, 3, 4, 5, 6, 2, 5, 0, 6, 1, 4, 3, 5, 2, 0];
        let mut saw_perm_quarantine = false;
        for &idx in &schedule {
            if matches!(
                guard_perm.evaluate(states[idx], 0, false),
                DyadicBanachVerdict::QuasiPeriodicThrashQuarantined { .. }
            ) {
                saw_perm_quarantine = true;
                break;
            }
        }
        assert!(
            saw_perm_quarantine,
            "permuted quasi-periodic zero-sink schedule must be quarantined"
        );
    }

    #[test]
    fn dyadic_banach_guard_defers_multiscale_spend_staircase_invisible_to_morse_gate() {
        // Configure IntegerMorseSpendGate with threshold = 4 * 100 = 400 cents/step.
        let mut morse = IntegerMorseSpendGate::new(MorseSpendGateConfig {
            chi2_integer_ratio: 4,
            min_baseline_delta: 100,
            ewma_shift: 3,
            enforce_pending_hold: true,
            initial_baseline_spend: None,
        });
        let mut banach = DyadicBanachGuard::new(DyadicBanachConfig::default());
        let pay_fp = fp("payments.transfer", "{\"to\":\"acct-1\"}", true);

        // Multi-step staircase incrementing by +250 cents per call (< 400 Morse threshold).
        let mut deferred_at = None;
        for step in 0..12i64 {
            let cents = 100 + step * 250;
            // Single-tick Morse gate sees every step as Nominal.
            assert!(
                matches!(
                    morse.evaluate(cents, false),
                    MorseSpendVerdict::Nominal { .. }
                ),
                "step {step} ({cents} cents) stayed below single-tick Morse threshold"
            );
            match banach.evaluate(pay_fp, cents, false) {
                DyadicBanachVerdict::Nominal { chirality_q16, .. } => {
                    assert!(
                        chirality_q16 > 0,
                        "spend cascade must remain homochiral-positive"
                    );
                }
                DyadicBanachVerdict::SpendSurgeDeferred {
                    besov_peak,
                    spend_banach_cap,
                } => {
                    assert!(besov_peak > spend_banach_cap);
                    deferred_at = Some((step, cents));
                    break;
                }
                other => panic!("unexpected verdict on spend staircase: {other:?}"),
            }
        }
        let (_step, deferred_cents) =
            deferred_at.expect("multi-scale Besov guard must defer spend staircase");

        // Fail-closed: retrying the deferred spend remains deferred without mutating state.
        let pre_retry = banach.clone();
        assert!(matches!(
            banach.evaluate(pay_fp, deferred_cents, false),
            DyadicBanachVerdict::SpendSurgeDeferred { .. }
        ));
        assert_eq!(banach, pre_retry);

        // Pre-authorization bypasses SpendSurgeDeferred immediately and commits stepped state.
        assert!(matches!(
            banach.evaluate(pay_fp, deferred_cents, true),
            DyadicBanachVerdict::PreAuthorized { .. }
        ));
        assert_ne!(banach, pre_retry);
    }

    #[test]
    fn dyadic_banach_guard_handles_extremes_and_pre_authorized_bypass() {
        let mut guard = DyadicBanachGuard::new(DyadicBanachConfig::default());
        let pay_fp = fp("pay", "{}", true);

        // Massive single-call spend spike cannot evade SpendSurgeDeferred via surge damping collapse.
        assert!(matches!(
            guard.evaluate(pay_fp, i64::MAX, false),
            DyadicBanachVerdict::SpendSurgeDeferred {
                besov_peak,
                spend_banach_cap,
            } if besov_peak > spend_banach_cap
        ));
        // Pre-authorized massive spend is permitted without overflow/panic and stays bounded.
        assert!(matches!(
            guard.evaluate(pay_fp, i64::MAX, true),
            DyadicBanachVerdict::PreAuthorized { .. }
        ));
        assert!(guard.besov_peak_q16() >= 0);
        assert!(
            (-65_536..=65_536).contains(&guard.cascade_chirality_q16()),
            "chirality index must stay in [-65536, 65536]"
        );

        // Negative spend treated safely without panic.
        let ro_fp = fp("read", "{}", false);
        let _ = guard.evaluate(ro_fp, i64::MIN, false);
    }
}
