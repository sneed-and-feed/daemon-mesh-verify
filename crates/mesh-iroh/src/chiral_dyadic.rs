//! `#![forbid(unsafe_code)]`, zero-float, 64-byte-aligned 8-shell Littlewood–Paley chiral
//! dyadic cascade (`ChiralDyadicCell64`) normed in discrete Besov `B^s_{infty, 1}` Banach space,
//! coupled to a branchless `T^2` helical phase oscillator (`HelicalPhaseT2`) and a deterministic
//! 4-regular twisted-torus circulant topology (`HelicalTorusTopology`).
//!
//! All hot-path kernel arithmetic (`ct_abs_u64`, `ct_clamp_i64`, `ct_div_pow2_12`, `ct_trunc_shr`,
//! `ct_sdiv_q32`, `nr_step_q54`, `ct_recip_octave_q54`, `cayley_so2_q12`, `besov_peak_norm`,
//! `viscous_damp`, `step`, and `HelicalPhaseT2::pitch_q12`) uses fixed-width integer operations
//! with zero floating-point arithmetic, zero hardware `idiv` instructions, and zero data-dependent
//! branches.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Number of Littlewood–Paley dyadic shells per chiral lane.
pub const DYADIC_SHELLS: usize = 8;

/// Q12 fixed-point unit (`1.0 == 4096`).
pub const Q12_ONE: i64 = 4096;

/// Q16.16 fixed-point unit (`1.0 == 65536`).
pub const Q16_ONE: i64 = 65_536;

/// 64-bit unsigned optimization barrier preventing LLVM's `X86CmovConverterPass` from
/// converting constant-time bitwise masks into data-dependent conditional branches.
/// Disabled under Kani so CBMC verifies pure bit-vector arithmetic directly.
#[allow(unexpected_cfgs)]
#[inline(always)]
#[must_use]
fn ct_barrier_u64(v: u64) -> u64 {
    #[cfg(not(kani))]
    {
        core::hint::black_box(v)
    }
    #[cfg(kani)]
    {
        v
    }
}

/// 64-bit signed optimization barrier paired with [`ct_barrier_u64`].
#[allow(unexpected_cfgs)]
#[inline(always)]
#[must_use]
fn ct_barrier_i64(v: i64) -> i64 {
    #[cfg(not(kani))]
    {
        core::hint::black_box(v)
    }
    #[cfg(kani)]
    {
        v
    }
}

/// Branchless signed less-than mask: returns `-1i64` if `a < b`, else `0i64`,
/// with zero arithmetic overflow across the full `i64` domain.
#[inline(always)]
#[must_use]
fn ct_lt_mask_i64(a: i64, b: i64) -> i64 {
    let diff = a.wrapping_sub(b);
    let xor = a ^ b;
    let msb = (xor & a) | ((!xor) & diff);
    ct_barrier_i64(msb >> 63)
}

/// Branchless unsigned less-than mask: returns `u64::MAX` if `a < b`, else `0u64`.
#[inline(always)]
#[must_use]
fn ct_lt_mask_u64(a: u64, b: u64) -> u64 {
    let borrow_msb = ((!a) & b) | (((!a) | b) & a.wrapping_sub(b));
    ct_barrier_u64(((borrow_msb as i64) >> 63) as u64)
}

/// Branchless saturating unsigned subtraction `a.saturating_sub(b)`.
#[inline(always)]
#[must_use]
fn ct_sub_sat_u64(a: u64, b: u64) -> u64 {
    let lt = ct_lt_mask_u64(a, b);
    a.wrapping_sub(b) & !lt
}

/// Branchless unsigned minimum `min(a, b)`.
#[inline(always)]
#[must_use]
fn ct_min_u64(a: u64, b: u64) -> u64 {
    let lt = ct_lt_mask_u64(a, b);
    (a & lt) | (b & !lt)
}

/// 64-byte cache-line-aligned 8-shell chiral dyadic cascade state (`32 B` homochiral `u_plus`
/// + `32 B` heterochiral `u_minus`, Q16.16 signed amplitudes).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChiralDyadicCell64 {
    /// 32 B (`2 x v128 i32x4`): Homochiral / coherent upscale lane (Q16.16).
    pub u_plus: [i32; DYADIC_SHELLS],
    /// 32 B (`2 x v128 i32x4`): Heterochiral / high-`k` churn lane (Q16.16).
    pub u_minus: [i32; DYADIC_SHELLS],
}

const _: () = {
    assert!(core::mem::size_of::<ChiralDyadicCell64>() == 64);
    assert!(core::mem::align_of::<ChiralDyadicCell64>() == 64);
};

impl Default for ChiralDyadicCell64 {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl ChiralDyadicCell64 {
    /// Identically zero 8-shell chiral dyadic state.
    pub const ZERO: Self = Self {
        u_plus: [0; DYADIC_SHELLS],
        u_minus: [0; DYADIC_SHELLS],
    };

    /// Branchless absolute value `|x|` widened to `u64` (exact for `i32::MIN`).
    #[inline(always)]
    #[must_use]
    pub const fn ct_abs_u64(x: i32) -> u64 {
        let v = x as i64;
        let m = v >> 63;
        ((v ^ m) - m) as u64
    }

    /// Branchless signed clamp `v.clamp(lo, hi)` with zero overflow across all `i64` inputs
    /// (requires `lo <= hi`).
    #[inline(always)]
    #[must_use]
    pub fn ct_clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
        let lt_lo = ct_lt_mask_i64(v, lo);
        let v1 = (lo & lt_lo) | (v & !lt_lo);
        let gt_hi = ct_lt_mask_i64(hi, v1);
        (hi & gt_hi) | (v1 & !gt_hi)
    }

    /// Branchless truncating-toward-zero right shift `v / 2^K` (`1 <= K <= 62`)
    /// using pure ALU operations with zero `icmp`/`cmov`/`idiv`.
    #[inline(always)]
    #[must_use]
    pub const fn ct_trunc_shr<const K: u32>(v: i64) -> i64 {
        let bias = (v >> 63) & ((1i64 << K) - 1);
        v.wrapping_add(bias) >> K
    }

    /// Branchless truncating-toward-zero division by `4096` (`prod / 4096`),
    /// eliminating two's-complement `-1` negative floor stalls.
    #[inline(always)]
    #[must_use]
    pub const fn ct_div_pow2_12(prod: i64) -> i64 {
        Self::ct_trunc_shr::<12>(prod)
    }

    /// Hardware-constant-time signed truncating division `num / denom`
    /// for `denom in [2^24, 2^25]` and `|num| < denom * 2^32`.
    ///
    /// Executes a fixed 32-step branchless shift-subtract loop with zero `idiv` instructions,
    /// zero data-dependent branches (mask hardened via [`ct_barrier_u64`]), and bit-exact
    /// parity with `num / denom`.
    #[inline(always)]
    #[must_use]
    pub fn ct_sdiv_q32(num: i64, denom: i64) -> i64 {
        let sign = ct_barrier_i64(num >> 63);
        let abs_num = (num ^ sign).wrapping_sub(sign) as u64;
        let d = denom as u64;

        let mut rem = abs_num;
        let mut q = 0u64;
        let mut step = 0u32;
        while step < 32 {
            let bit = 31 - step;
            let shifted_d = d << bit;
            let borrow = rem.wrapping_sub(shifted_d) >> 63;
            let keep = 1u64 - borrow;
            let mask = ct_barrier_u64(0u64.wrapping_sub(keep));
            rem = rem.wrapping_sub(shifted_d & mask);
            q |= (1u64 << bit) & mask;
            step += 1;
        }

        let qi = q as i64;
        (qi ^ sign).wrapping_sub(sign)
    }

    /// Single Newton–Raphson reciprocal refinement step in Q54 fixed-point:
    /// `r_{k+1} = floor(r_k * (2^31 - ceil(d * r_k / 2^24)) / 2^30)`.
    ///
    /// Guarantees monotonic underestimation (`d * r_{k+1} <= 2^54`) across the entire
    /// single octave `d in [2^24, 2^25]` with zero loops, zero branches, and zero `idiv`.
    #[inline(always)]
    #[must_use]
    pub const fn nr_step_q54(d: u32, r: u32) -> u32 {
        let p = (((d as u64) * (r as u64) + 0x00FF_FFFFu64) >> 24) as u32;
        let q = 0x8000_0000u32 - p;
        (((r as u64) * (q as u64)) >> 30) as u32
    }

    /// Branchless `+1` ULP polish: increments `r` iff `d * (r + 1) <= 2^54`.
    #[inline(always)]
    #[must_use]
    fn ct_recip_polish_step(d: u32, r: u32) -> u32 {
        let next_r = (r as u64) + 1;
        let prod = (d as u64) * next_r;
        // `lt = u64::MAX` iff `2^54 < prod`, so `!lt = u64::MAX` iff `prod <= 2^54`.
        let le_mask = !ct_lt_mask_u64(1u64 << 54, prod);
        (r as u64 + (1u64 & le_mask)) as u32
    }

    /// Single-octave exact reciprocal: returns `floor(2^54 / d)` (0 ULP error across all
    /// `16,777,217` integers `d in [2^24, 2^25]`, guaranteeing `d * r <= 2^54` and exact
    /// identity/90-degree rotations at `w = 0, ±4096`). Zero loops, zero branches, zero `idiv`.
    #[inline(always)]
    #[must_use]
    pub fn ct_recip_octave_q54(d: u32) -> u32 {
        let r0 = 1_515_870_810u32 - (((505_290_270u64 * (d as u64)) >> 24) as u32);
        let r1 = Self::nr_step_q54(d, r0);
        let r2 = Self::nr_step_q54(d, r1);
        let r3 = Self::nr_step_q54(d, r2);
        let r4 = Self::ct_recip_polish_step(d, r3);
        Self::ct_recip_polish_step(d, r4)
    }

    /// Overflow-free, `idiv`-free constant-time rational Cayley `SO(2)` rotor for
    /// `w_q12` clamped to `[-4096, 4096]`.
    ///
    /// Computes one shared exact Q54 Newton–Raphson reciprocal ([`Self::ct_recip_octave_q54`])
    /// to form the Q30 unit-disk rotor `(c_q30, s_q30)` satisfying `c_q30^2 + s_q30^2 <= 2^60`,
    /// applies branchless truncating shifts ([`Self::ct_trunc_shr`]), and clamps to `i32`.
    ///
    /// Unbounded invariant: `(x' as i128)^2 + (y' as i128)^2 <= (x as i128)^2 + (y as i128)^2`
    /// holds across all `(x, y, w_q12) in i32^3` with zero arithmetic overflow.
    #[inline(always)]
    #[must_use]
    pub fn cayley_so2_q12(x: i32, y: i32, w_q12: i32) -> (i32, i32) {
        let w = Self::ct_clamp_i64(w_q12 as i64, -Q12_ONE, Q12_ONE) as i32;
        let w2 = (w * w) as u32;
        let d = (1u32 << 24) + w2;
        let r = Self::ct_recip_octave_q54(d);

        let n1 = (1u32 << 24) - w2;
        let n2 = 8192i32 * w;
        let c_q30 = (((n1 as u64) * (r as u64)) >> 24) as i32;
        let s_q30 = Self::ct_trunc_shr::<24>((n2 as i64) * (r as i64)) as i32;

        let vx = (c_q30 as i64) * (x as i64) - (s_q30 as i64) * (y as i64);
        let vy = (s_q30 as i64) * (x as i64) + (c_q30 as i64) * (y as i64);
        let qx = Self::ct_trunc_shr::<30>(vx);
        let qy = Self::ct_trunc_shr::<30>(vy);

        let cx = Self::ct_clamp_i64(qx, i32::MIN as i64, i32::MAX as i64) as i32;
        let cy = Self::ct_clamp_i64(qy, i32::MIN as i64, i32::MAX as i64) as i32;
        (cx, cy)
    }

    /// Discrete Besov `B^s_{infty, 1}` peak norm (`s_shift` clamped to `0..=2`):
    /// `sum_{n=0..7} 2^(s * n) * (|u_plus[n]| + |u_minus[n]|)`.
    ///
    /// Maximum possible value (`s = 2`, all lanes `i32::MIN`) is `21_845 * 2^32 < 2^47 < u64::MAX`.
    #[inline]
    #[must_use]
    pub fn besov_peak_norm(&self, s_shift: u32) -> u64 {
        let s = ct_min_u64(s_shift as u64, 2) as u32;
        let mut acc = 0u64;
        let mut n = 0usize;
        while n < DYADIC_SHELLS {
            let shell_l1 = Self::ct_abs_u64(self.u_plus[n]) + Self::ct_abs_u64(self.u_minus[n]);
            acc += shell_l1 << (s * (n as u32));
            n += 1;
        }
        acc
    }

    /// Pure scale-dependent viscous damping stage using truncating `/ 4096` arithmetic.
    ///
    /// Guarantees strict monotonic decrease of `besov_peak_norm(0)` whenever `nu_q12 > 0`
    /// and the cell is non-zero, and finite-step convergence to [`Self::ZERO`].
    #[inline]
    pub fn viscous_damp(&mut self, nu_q12: u16) {
        let nu = Self::ct_clamp_i64(nu_q12 as i64, 0, Q12_ONE);
        let mut j = 0usize;
        while j < DYADIC_SHELLS {
            let shift = if j < 5 { j } else { 5 };
            let damp_q12 = Self::ct_clamp_i64(nu << shift, 0, Q12_ONE);
            let keep_q12 = Q12_ONE - damp_q12;
            self.u_plus[j] = Self::ct_div_pow2_12((self.u_plus[j] as i64) * keep_q12) as i32;
            self.u_minus[j] = Self::ct_div_pow2_12((self.u_minus[j] as i64) * keep_q12) as i32;
            j += 1;
        }
    }

    /// Advance one chiral dyadic cascade + Besov `B^0_{infty, 1}` Banach surge-damping step.
    ///
    /// Preserves exact `L^2` energy non-increase (`l2_energy_u128()` never rises) across all
    /// inputs and applies smooth quadratic surge viscosity whenever `besov_peak_norm(0) > besov_cap`.
    pub fn step(&mut self, nu_base_q12: u16, besov_cap: u64, pitch_q12: u16) {
        let pitch = Self::ct_clamp_i64(pitch_q12 as i64, 0, Q12_ONE);
        let fwd_bias = Q12_ONE - pitch;

        // 1. Heterochiral forward cascade pairs: (u_plus[n], u_minus[n + 1]) driven by u_minus[n]
        let mut n = 0usize;
        while n < DYADIC_SHELLS - 1 {
            let sh = if n < 4 { n } else { 4 };
            let raw_rate = ((((self.u_minus[n] as i64) >> 10) * fwd_bias) >> 12) << sh;
            let rate = Self::ct_clamp_i64(raw_rate, -Q12_ONE, Q12_ONE) as i32;
            let (up, um_next) = Self::cayley_so2_q12(self.u_plus[n], self.u_minus[n + 1], rate);
            self.u_plus[n] = up;
            self.u_minus[n + 1] = um_next;
            n += 1;
        }

        // 2. Homochiral inverse cascade pairs: (u_plus[idx], u_plus[idx + 1]) driven by u_plus[idx + 1]
        let mut k = DYADIC_SHELLS - 1;
        while k > 0 {
            let idx = k - 1;
            let sh = if idx < 4 { idx } else { 4 };
            let raw_rate = -(((((self.u_plus[idx + 1] as i64) >> 10) * pitch) >> 12) << sh);
            let rate = Self::ct_clamp_i64(raw_rate, -Q12_ONE, Q12_ONE) as i32;
            let (up_lo, up_hi) = Self::cayley_so2_q12(self.u_plus[idx], self.u_plus[idx + 1], rate);
            self.u_plus[idx] = up_lo;
            self.u_plus[idx + 1] = up_hi;
            k -= 1;
        }

        // 3. Besov B^0_{infty, 1} surge viscosity (activates smoothly above besov_cap)
        let peak = self.besov_peak_norm(0);
        let excess = ct_sub_sat_u64(peak, besov_cap) >> 14;
        let clamped_excess = ct_min_u64(excess, 64);
        let surge = clamped_excess * clamped_excess;
        let nu_total = (nu_base_q12 as u64) + surge;
        let nu_q12 = ct_min_u64(nu_total, Q12_ONE as u64) as u16;
        self.viscous_damp(nu_q12);
    }

    /// Unweighted `l^1` norm of the homochiral lane `u_plus` over shell range `[start, end)`.
    ///
    /// Indices are clamped to `0..=8`; returns `0` when `start >= end`.
    #[inline]
    #[must_use]
    pub const fn homochiral_norm(&self, start: usize, end: usize) -> u64 {
        let lo = if start > DYADIC_SHELLS {
            DYADIC_SHELLS
        } else {
            start
        };
        let hi = if end > DYADIC_SHELLS {
            DYADIC_SHELLS
        } else {
            end
        };
        let mut acc = 0u64;
        let mut i = lo;
        while i < hi {
            acc += Self::ct_abs_u64(self.u_plus[i]);
            i += 1;
        }
        acc
    }

    /// Unweighted `l^1` norm of the heterochiral lane `u_minus` over shell range `[start, end)`.
    ///
    /// Indices are clamped to `0..=8`; returns `0` when `start >= end`.
    #[inline]
    #[must_use]
    pub const fn heterochiral_norm(&self, start: usize, end: usize) -> u64 {
        let lo = if start > DYADIC_SHELLS {
            DYADIC_SHELLS
        } else {
            start
        };
        let hi = if end > DYADIC_SHELLS {
            DYADIC_SHELLS
        } else {
            end
        };
        let mut acc = 0u64;
        let mut i = lo;
        while i < hi {
            acc += Self::ct_abs_u64(self.u_minus[i]);
            i += 1;
        }
        acc
    }

    /// Exact integer `L^2` Hilbert energy `sum_{n=0..7} (u_plus[n]^2 + u_minus[n]^2)` in `u128`.
    #[inline]
    #[must_use]
    pub const fn l2_energy_u128(&self) -> u128 {
        let mut acc = 0u128;
        let mut i = 0usize;
        while i < DYADIC_SHELLS {
            let ap = Self::ct_abs_u64(self.u_plus[i]) as u128;
            let am = Self::ct_abs_u64(self.u_minus[i]) as u128;
            acc += ap * ap + am * am;
            i += 1;
        }
        acc
    }

    /// Normalized signed chirality index in Q16.16 (`[-65536, +65536]`):
    /// `((homochiral_l1 - heterochiral_l1) << 16) / (homochiral_l1 + heterochiral_l1)`,
    /// returning `0` when the cell is identically zero.
    #[inline]
    #[must_use]
    pub const fn chirality_index_q16(&self) -> i64 {
        let plus = self.homochiral_norm(0, DYADIC_SHELLS) as i64;
        let minus = self.heterochiral_norm(0, DYADIC_SHELLS) as i64;
        let total = plus + minus;
        if total == 0 {
            0
        } else {
            ((plus - minus) << 16) / total
        }
    }

    /// Saturating injection of `delta` into homochiral shell `u_plus[shell]` (no-op if `shell >= 8`).
    #[inline]
    pub fn inject_homochiral(&mut self, shell: usize, delta: i32) {
        if let Some(slot) = self.u_plus.get_mut(shell) {
            *slot = slot.saturating_add(delta);
        }
    }

    /// Saturating injection of `delta` into heterochiral shell `u_minus[shell]` (no-op if `shell >= 8`).
    #[inline]
    pub fn inject_heterochiral(&mut self, shell: usize, delta: i32) {
        if let Some(slot) = self.u_minus.get_mut(shell) {
            *slot = slot.saturating_add(delta);
        }
    }
}

/// Fixed-point helical phase on the 2-torus `T^2 = (Z / 2^16 Z)^2`.
///
/// Couples modular `(p, q)` toroidal/poloidal winding with deterministic digest perturbation
/// and a trig-free branchless triangular-wave pitch factor in `[0, 4096]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelicalPhaseT2 {
    /// Toroidal winding angle in `[0, 65535]` (`[0, 2*pi)`).
    pub theta_tor: u16,
    /// Poloidal winding angle in `[0, 65535]` (`[0, 2*pi)`).
    pub theta_pol: u16,
}

impl HelicalPhaseT2 {
    /// Origin phase `(0, 0)` on `T^2`.
    pub const ZERO: Self = Self {
        theta_tor: 0,
        theta_pol: 0,
    };

    /// Construct a `HelicalPhaseT2` at explicit `(theta_tor, theta_pol)` angles.
    #[inline]
    #[must_use]
    pub const fn new(theta_tor: u16, theta_pol: u16) -> Self {
        Self {
            theta_tor,
            theta_pol,
        }
    }

    /// Advance the helical phase by modular `(p_tor, q_pol)` winding increments (`wrapping_add`).
    #[inline]
    pub fn step_winding(&mut self, p_tor: u16, q_pol: u16) {
        self.theta_tor = self.theta_tor.wrapping_add(p_tor);
        self.theta_pol = self.theta_pol.wrapping_add(q_pol);
    }

    /// Deterministically perturb `(theta_tor, theta_pol)` from a digest or arbitrary byte slice.
    ///
    /// Folds 4-byte little-endian lanes via XOR into `(d_tor, d_pol)` and applies modular
    /// `wrapping_add`, ensuring zero heap allocation and full input sensitivity.
    #[inline]
    pub fn perturb_from_bytes(&mut self, digest: &[u8]) {
        let mut d_tor = 0u16;
        let mut d_pol = 0u16;
        let mut i = 0usize;
        while i < digest.len() {
            let b = digest[i] as u16;
            match i & 3 {
                0 => d_tor ^= b,
                1 => d_tor ^= b << 8,
                2 => d_pol ^= b,
                _ => d_pol ^= b << 8,
            }
            i += 1;
        }
        self.theta_tor = self.theta_tor.wrapping_add(d_tor);
        self.theta_pol = self.theta_pol.wrapping_add(d_pol);
    }

    /// Trig-free branchless triangular-wave pitch in Q12 (`[0, 4096]`) evaluated at the
    /// helical phase coordinate `phi = theta_tor.wrapping_sub(theta_pol)`.
    ///
    /// Maps `phi = 0 -> 0`, `phi = 16384 | 49152 -> 2048`, and `phi = 32768 -> 4096`,
    /// satisfying exact even symmetry `pitch(phi) == pitch(-phi mod 2^16)`.
    #[inline(always)]
    #[must_use]
    pub const fn pitch_q12(&self) -> u16 {
        let phi = self.theta_tor.wrapping_sub(self.theta_pol);
        let signed = (phi as i16) as i32;
        let mask = signed >> 31;
        let tri = ((signed ^ mask) - mask) as u32;
        (tri >> 3) as u16
    }
}

/// Greatest common divisor `gcd(a, b)` via integer Euclidean algorithm.
#[inline]
#[must_use]
pub const fn gcd_usize(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Integer square root `floor(sqrt(n))` with zero floating-point arithmetic.
#[inline]
#[must_use]
const fn isqrt_usize(n: usize) -> usize {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Select a deterministic coprime toroidal chord `q` in `2..=n_peers - 2` nearest to
/// `floor(sqrt(n_peers))`, minimizing circulant `C_N(1, q)` hop diameter.
///
/// Returns `None` when no coprime chord exists in `2..=n_peers - 2` (`n_peers < 5` or `n_peers == 6`).
#[must_use]
pub const fn select_optimal_coprime_chord(n_peers: usize) -> Option<usize> {
    if n_peers < 5 {
        return None;
    }
    let lo = 2usize;
    let hi = n_peers - 2;
    let raw_target = isqrt_usize(n_peers);
    let target = if raw_target < lo {
        lo
    } else if raw_target > hi {
        hi
    } else {
        raw_target
    };

    let mut offset = 0usize;
    while offset <= hi - lo {
        if let Some(up) = target.checked_add(offset)
            && up <= hi
            && gcd_usize(n_peers, up) == 1
        {
            return Some(up);
        }
        if offset > 0
            && let Some(down) = target.checked_sub(offset)
            && down >= lo
            && gcd_usize(n_peers, down) == 1
        {
            return Some(down);
        }
        offset += 1;
    }
    None
}

/// Compute the 4 distinct circulant `C_N(1, q)` neighbor indices
/// `[+1 mod N, -1 mod N, +q mod N, -q mod N]` for `idx < n_peers`,
/// returning `None` if `n_peers < 5`, `q` is outside `2..=n_peers - 2`,
/// `gcd(n_peers, q) != 1`, or `idx >= n_peers`.
#[inline]
#[must_use]
pub const fn helical_torus_neighbor_indices(
    n_peers: usize,
    chord_q: usize,
    idx: usize,
) -> Option<[usize; 4]> {
    if n_peers < 5
        || chord_q < 2
        || chord_q > n_peers - 2
        || gcd_usize(n_peers, chord_q) != 1
        || idx >= n_peers
    {
        return None;
    }
    let p_plus = if idx + 1 == n_peers { 0 } else { idx + 1 };
    let p_minus = if idx == 0 { n_peers - 1 } else { idx - 1 };
    let n_minus_q = n_peers - chord_q;
    let t_plus = if idx >= n_minus_q {
        idx - n_minus_q
    } else {
        idx + chord_q
    };
    let t_minus = if idx >= chord_q {
        idx - chord_q
    } else {
        idx + n_minus_q
    };
    Some([p_plus, p_minus, t_plus, t_minus])
}

/// Validation errors raised when constructing a [`HelicalTorusTopology`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HelicalTopologyError {
    #[error("helical torus requires at least {min_required} peers, got {count}")]
    InsufficientPeers { count: usize, min_required: usize },
    #[error("toroidal chord q={chord_q} out of valid range 2..={} for n_peers={n_peers}", n_peers.saturating_sub(2))]
    ChordOutOfRange { n_peers: usize, chord_q: usize },
    #[error("toroidal chord q={chord_q} is not coprime to n_peers={n_peers} (gcd={gcd})")]
    ChordNotCoprime {
        n_peers: usize,
        chord_q: usize,
        gcd: usize,
    },
    #[error("no valid coprime toroidal chord in 2..={} exists for n_peers={n_peers}", n_peers.saturating_sub(2))]
    NoCoprimeChordAvailable { n_peers: usize },
}

/// Deterministic 4-regular twisted-torus circulant graph `C_N(1, q)` over an ordered `BTreeSet<Id>`.
///
/// Guarantees `n_peers >= 5`, `2 <= q <= n_peers - 2`, and `gcd(n_peers, q) == 1`, so every
/// member node has 2 poloidal neighbors (`±1 mod N`) and 2 toroidal chord neighbors (`±q mod N`),
/// all 4 strictly distinct and symmetric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelicalTorusTopology<Id: Ord + Copy> {
    ring: Vec<Id>,
    chord_q: usize,
}

impl<Id: Ord + Copy> HelicalTorusTopology<Id> {
    /// Minimum peer count required to form a non-degenerate 4-regular `C_N(1, q)` torus.
    pub const MIN_PEERS: usize = 5;

    /// Construct a validated `C_N(1, chord_q)` helical torus topology from a `BTreeSet<Id>`.
    pub fn new(peers: &BTreeSet<Id>, chord_q: usize) -> Result<Self, HelicalTopologyError> {
        let n_peers = peers.len();
        if n_peers < Self::MIN_PEERS {
            return Err(HelicalTopologyError::InsufficientPeers {
                count: n_peers,
                min_required: Self::MIN_PEERS,
            });
        }
        if chord_q < 2 || chord_q > n_peers - 2 {
            return Err(HelicalTopologyError::ChordOutOfRange { n_peers, chord_q });
        }
        let g = gcd_usize(n_peers, chord_q);
        if g != 1 {
            return Err(HelicalTopologyError::ChordNotCoprime {
                n_peers,
                chord_q,
                gcd: g,
            });
        }
        let ring: Vec<Id> = peers.iter().copied().collect();
        Ok(Self { ring, chord_q })
    }

    /// Construct a validated `C_N(1, q)` topology using [`select_optimal_coprime_chord`].
    pub fn with_optimal_chord(peers: &BTreeSet<Id>) -> Result<Self, HelicalTopologyError> {
        let n_peers = peers.len();
        if n_peers < Self::MIN_PEERS {
            return Err(HelicalTopologyError::InsufficientPeers {
                count: n_peers,
                min_required: Self::MIN_PEERS,
            });
        }
        let chord_q = select_optimal_coprime_chord(n_peers)
            .ok_or(HelicalTopologyError::NoCoprimeChordAvailable { n_peers })?;
        Self::new(peers, chord_q)
    }

    /// Number of peers in the sorted torus ring (`>= 5`).
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// Always `false` for a constructed topology (`len() >= 5`).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Coprime toroidal chord stride `q`.
    #[inline]
    #[must_use]
    pub const fn chord_q(&self) -> usize {
        self.chord_q
    }

    /// Ordered slice of all peers on the ring.
    #[inline]
    #[must_use]
    pub fn peers(&self) -> &[Id] {
        &self.ring
    }

    /// Lookup a peer's canonical ring index in `0..self.len()`.
    #[inline]
    #[must_use]
    pub fn index_of(&self, node: Id) -> Option<usize> {
        self.ring.binary_search(&node).ok()
    }

    /// Return the 2 poloidal neighbors (`+1 mod N`, `-1 mod N`) of `node`.
    #[inline]
    #[must_use]
    pub fn poloidal_neighbors(&self, node: Id) -> Option<[Id; 2]> {
        let idx = self.index_of(node)?;
        let [p_plus, p_minus, _, _] =
            helical_torus_neighbor_indices(self.ring.len(), self.chord_q, idx)?;
        Some([self.ring[p_plus], self.ring[p_minus]])
    }

    /// Return the 2 toroidal chord neighbors (`+q mod N`, `-q mod N`) of `node`.
    #[inline]
    #[must_use]
    pub fn toroidal_neighbors(&self, node: Id) -> Option<[Id; 2]> {
        let idx = self.index_of(node)?;
        let [_, _, t_plus, t_minus] =
            helical_torus_neighbor_indices(self.ring.len(), self.chord_q, idx)?;
        Some([self.ring[t_plus], self.ring[t_minus]])
    }

    /// Return all 4 distinct neighbors (`[+1, -1, +q, -q] mod N`) of `node`.
    #[inline]
    #[must_use]
    pub fn all_neighbors(&self, node: Id) -> Option<[Id; 4]> {
        let idx = self.index_of(node)?;
        let [p_plus, p_minus, t_plus, t_minus] =
            helical_torus_neighbor_indices(self.ring.len(), self.chord_q, idx)?;
        Some([
            self.ring[p_plus],
            self.ring[p_minus],
            self.ring[t_plus],
            self.ring[t_minus],
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_i32(&mut self) -> i32 {
            self.next_u64() as i32
        }
    }

    #[test]
    fn cell_layout_and_runtime_alignment_are_64_bytes() {
        assert_eq!(core::mem::size_of::<ChiralDyadicCell64>(), 64);
        assert_eq!(core::mem::align_of::<ChiralDyadicCell64>(), 64);

        let bank = [ChiralDyadicCell64::ZERO; 4];
        for cell in &bank {
            let addr = core::ptr::from_ref(cell) as usize;
            assert_eq!(addr % 64, 0);
        }
    }

    #[test]
    fn ct_abs_clamp_and_div_pow2_12_exact_parity() {
        let abs_cases = [
            0,
            1,
            -1,
            4095,
            -4095,
            4096,
            -4096,
            i32::MAX,
            i32::MIN,
            i32::MIN + 1,
        ];
        for x in abs_cases {
            assert_eq!(ChiralDyadicCell64::ct_abs_u64(x), (x as i64).unsigned_abs());
        }

        let clamp_vals = [
            i64::MIN,
            i64::MIN + 1,
            i32::MIN as i64 - 1,
            i32::MIN as i64,
            -4097,
            -4096,
            -1,
            0,
            1,
            4096,
            4097,
            i32::MAX as i64,
            i32::MAX as i64 + 1,
            i64::MAX - 1,
            i64::MAX,
        ];
        let bounds = [
            (-4096i64, 4096i64),
            (0, 4096),
            (i32::MIN as i64, i32::MAX as i64),
            (i64::MIN, i64::MAX),
            (-100, -100),
            (i64::MIN, i64::MIN + 5),
            (i64::MAX - 5, i64::MAX),
        ];
        for (lo, hi) in bounds {
            for v in clamp_vals {
                assert_eq!(ChiralDyadicCell64::ct_clamp_i64(v, lo, hi), v.clamp(lo, hi));
            }
        }

        for prod in -8200i64..=8200i64 {
            assert_eq!(ChiralDyadicCell64::ct_div_pow2_12(prod), prod / 4096);
        }
        let extreme_prods = [
            i64::MIN,
            i64::MIN + 1,
            i64::MIN + 4095,
            i64::MIN + 4096,
            -(1i64 << 45) - 1,
            -(1i64 << 45),
            (1i64 << 45) - 1,
            1i64 << 45,
            i64::MAX - 4096,
            i64::MAX - 1,
            i64::MAX,
        ];
        for prod in extreme_prods {
            assert_eq!(ChiralDyadicCell64::ct_div_pow2_12(prod), prod / 4096);
        }
    }

    #[test]
    fn ct_sdiv_q32_exact_parity_edge_cases_and_sweep() {
        let denoms = [
            1i64 << 24,
            (1i64 << 24) + 1,
            (1i64 << 24) + 4096,
            (1i64 << 24) + (1i64 << 22) + 137,
            (1i64 << 25) - 1,
            1i64 << 25,
        ];
        let q_targets = [
            0u64,
            1,
            2,
            3,
            4095,
            4096,
            65_535,
            65_536,
            (1u64 << 31) - 1,
            1u64 << 31,
            3_037_000_499,
            (1u64 << 32) - 2,
            (1u64 << 32) - 1,
        ];
        for denom in denoms {
            for q in q_targets {
                for rem_off in [0i64, 1, denom / 2, denom - 1] {
                    let mag = (q as i64) * denom + rem_off;
                    assert_eq!(ChiralDyadicCell64::ct_sdiv_q32(mag, denom), mag / denom);
                    assert_eq!(ChiralDyadicCell64::ct_sdiv_q32(-mag, denom), (-mag) / denom);
                }
            }
        }

        let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
        for _ in 0..25_000 {
            let w = ((rng.next_u64() % 8193) as i64) - 4096;
            let denom = (1i64 << 24) + w * w;
            let max_num = denom * ((1i64 << 32) - 1);
            let mag = (rng.next_u64() % (max_num as u64)) as i64;
            let num = if (rng.next_u64() & 1) == 0 { mag } else { -mag };
            assert_eq!(ChiralDyadicCell64::ct_sdiv_q32(num, denom), num / denom);
        }
    }

    #[test]
    fn ct_trunc_shr_exact_parity_across_k() {
        let samples = [
            i64::MIN,
            i64::MIN + 1,
            -(1i64 << 62),
            -(1i64 << 54) - 1,
            -(1i64 << 54),
            -(1i64 << 30) - 1,
            -(1i64 << 30),
            -(1i64 << 30) + 1,
            -(1i64 << 24) - 1,
            -(1i64 << 24),
            -(1i64 << 24) + 1,
            -4097,
            -4096,
            -4095,
            -1,
            0,
            1,
            4095,
            4096,
            4097,
            (1i64 << 24) - 1,
            1i64 << 24,
            (1i64 << 24) + 1,
            (1i64 << 30) - 1,
            1i64 << 30,
            (1i64 << 30) + 1,
            1i64 << 54,
            1i64 << 62,
            i64::MAX - 1,
            i64::MAX,
        ];
        for v in samples {
            assert_eq!(ChiralDyadicCell64::ct_trunc_shr::<12>(v), v / (1i64 << 12));
            assert_eq!(ChiralDyadicCell64::ct_trunc_shr::<24>(v), v / (1i64 << 24));
            assert_eq!(ChiralDyadicCell64::ct_trunc_shr::<30>(v), v / (1i64 << 30));
        }
    }

    #[test]
    fn ct_recip_octave_q54_boundary_and_stride_exact() {
        const LO: u32 = 1u32 << 24;
        const HI: u32 = 1u32 << 25;

        // Exact power-of-two endpoints preserve 0° and ±90° identity invariance.
        assert_eq!(ChiralDyadicCell64::ct_recip_octave_q54(LO), 1u32 << 30);
        assert_eq!(ChiralDyadicCell64::ct_recip_octave_q54(HI), 1u32 << 29);

        let mut samples = Vec::new();
        for off in 0u32..=8 {
            samples.push(LO + off);
            samples.push(HI - off);
        }
        for w in [0u32, 1, 2, 17, 1024, 1697, 2048, 3000, 4095, 4096] {
            samples.push(LO + w * w);
        }
        let mut d = LO;
        while d <= HI {
            samples.push(d);
            d = d.saturating_add(262_144);
        }

        for d in samples {
            let exact = (1u64 << 54) / (d as u64);
            let r0 = 1_515_870_810u32 - (((505_290_270u64 * (d as u64)) >> 24) as u32);
            let r1 = ChiralDyadicCell64::nr_step_q54(d, r0);
            let r2 = ChiralDyadicCell64::nr_step_q54(d, r1);
            let r3 = ChiralDyadicCell64::nr_step_q54(d, r2);
            assert!(
                (r3 as u64) <= exact && exact - (r3 as u64) <= 2,
                "3-step NR error > 2 ULP for d={d}: r3={r3}, exact={exact}"
            );
            let r = ChiralDyadicCell64::ct_recip_octave_q54(d);
            assert_eq!(
                r as u64, exact,
                "polished reciprocal mismatch for d={d}: got {r}, expected {exact}"
            );
            assert!((d as u64) * (r as u64) <= (1u64 << 54));
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn ct_recip_octave_q54_exhaustive_octave_zero_ulp() {
        const LO: u32 = 1u32 << 24;
        const HI: u32 = 1u32 << 25;

        let mut max_nr3_err = 0u64;
        for d in LO..=HI {
            let exact = (1u64 << 54) / (d as u64);
            let r0 = 1_515_870_810u32 - (((505_290_270u64 * (d as u64)) >> 24) as u32);
            let r1 = ChiralDyadicCell64::nr_step_q54(d, r0);
            let r2 = ChiralDyadicCell64::nr_step_q54(d, r1);
            let r3 = ChiralDyadicCell64::nr_step_q54(d, r2);
            assert!(
                (r3 as u64) <= exact,
                "3-step NR overestimated at d={d}: r3={r3} > exact={exact}"
            );
            let err = exact - (r3 as u64);
            assert!(
                err <= 2,
                "3-step NR error > 2 ULP at d={d}: err={err}, r3={r3}, exact={exact}"
            );
            if err > max_nr3_err {
                max_nr3_err = err;
            }

            let r = ChiralDyadicCell64::ct_recip_octave_q54(d);
            assert_eq!(
                r as u64, exact,
                "ct_recip_octave_q54 failed 0-ULP check at d={d}: got {r}, exact={exact}"
            );
            assert!((d as u64) * (r as u64) <= (1u64 << 54));
        }
        assert!(max_nr3_err <= 2);

        // Exhaustive check of all 8,193 clamped Q12 angles w in [-4096, 4096]:
        // shared Q30 rotor stays inside the closed unit disk c_q30^2 + s_q30^2 <= 2^60.
        for w in -4096i32..=4096i32 {
            let w2 = (w * w) as u32;
            let d = LO + w2;
            let r = ChiralDyadicCell64::ct_recip_octave_q54(d);
            let n1 = LO - w2;
            let n2 = 8192i32 * w;
            let c_q30 = (((n1 as u64) * (r as u64)) >> 24) as i64;
            let s_q30 = ChiralDyadicCell64::ct_trunc_shr::<24>((n2 as i64) * (r as i64));
            let norm_sq = (c_q30 as i128) * (c_q30 as i128) + (s_q30 as i128) * (s_q30 as i128);
            assert!(
                norm_sq <= (1i128 << 60),
                "Q30 rotor exceeded unit disk at w={w}: c={c_q30}, s={s_q30}"
            );
        }
    }

    #[test]
    fn cayley_so2_q12_corner_overflow_free_and_l2_non_increasing() {
        // Explicit corner inputs that would wrap-overflow without i32 clamping:
        let (rx1, ry1) = ChiralDyadicCell64::cayley_so2_q12(0, i32::MIN, 4096);
        assert_eq!((rx1, ry1), (i32::MAX, 0));
        assert!(
            (rx1 as i128).pow(2) + (ry1 as i128).pow(2)
                <= (0i128).pow(2) + (i32::MIN as i128).pow(2)
        );

        let (rx2, ry2) = ChiralDyadicCell64::cayley_so2_q12(i32::MIN, i32::MIN, 1697);
        assert!(
            (rx2 as i128).pow(2) + (ry2 as i128).pow(2)
                <= (i32::MIN as i128).pow(2) + (i32::MIN as i128).pow(2)
        );

        let (rx3, ry3) = ChiralDyadicCell64::cayley_so2_q12(i32::MAX, i32::MAX, -1697);
        assert!(
            (rx3 as i128).pow(2) + (ry3 as i128).pow(2)
                <= (i32::MAX as i128).pow(2) + (i32::MAX as i128).pow(2)
        );

        // Identity at w = 0 across all corner values.
        let corners = [i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX];
        let ws = [
            i32::MIN,
            -4097,
            -4096,
            -1697,
            -1,
            0,
            1,
            1697,
            4096,
            4097,
            i32::MAX,
        ];
        for x in corners {
            for y in corners {
                assert_eq!(ChiralDyadicCell64::cayley_so2_q12(x, y, 0), (x, y));
                let r2_before = (x as i128) * (x as i128) + (y as i128) * (y as i128);
                for w in ws {
                    let (nx, ny) = ChiralDyadicCell64::cayley_so2_q12(x, y, w);
                    let r2_after = (nx as i128) * (nx as i128) + (ny as i128) * (ny as i128);
                    assert!(
                        r2_after <= r2_before,
                        "L^2 increased for ({x}, {y}, {w}) -> ({nx}, {ny})"
                    );
                }
            }
        }

        // Exact 90-degree rotation on interior ball: (x, y) -> (-y, x) at w = 4096.
        assert_eq!(
            ChiralDyadicCell64::cayley_so2_q12(123_456, -789_012, 4096),
            (789_012, 123_456)
        );

        // Deterministic sweep over 15,000 random (x, y, w) triples.
        let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
        for _ in 0..15_000 {
            let x = rng.next_i32();
            let y = rng.next_i32();
            let w = rng.next_i32();
            let (nx, ny) = ChiralDyadicCell64::cayley_so2_q12(x, y, w);
            let before = (x as i128) * (x as i128) + (y as i128) * (y as i128);
            let after = (nx as i128) * (nx as i128) + (ny as i128) * (ny as i128);
            assert!(after <= before);
        }
    }

    #[test]
    fn viscous_damp_negative_lanes_converge_to_zero_without_stall() {
        // Specifically tests the two's-complement `-1` floor stall fix.
        let mut neg_ones = ChiralDyadicCell64 {
            u_plus: [-1; 8],
            u_minus: [-1; 8],
        };
        assert_eq!(neg_ones.besov_peak_norm(0), 16);
        neg_ones.viscous_damp(1);
        assert_eq!(neg_ones, ChiralDyadicCell64::ZERO);
        assert_eq!(neg_ones.besov_peak_norm(0), 0);

        // Mixed large negative & positive amplitudes converge strictly to ZERO.
        let mut cell = ChiralDyadicCell64 {
            u_plus: [-50_000, -1, 77_777, -3_000, i32::MIN, -123, 42, -9_999],
            u_minus: [-1, -2, -4_096, -8_192, -65_536, i32::MIN, -7, -1_000_000],
        };
        let mut steps = 0usize;
        while cell != ChiralDyadicCell64::ZERO {
            let before = cell.besov_peak_norm(0);
            let l2_before = cell.l2_energy_u128();
            cell.viscous_damp(64);
            let after = cell.besov_peak_norm(0);
            let l2_after = cell.l2_energy_u128();
            assert!(after < before, "strict Besov decay failed at step {steps}");
            assert!(l2_after < l2_before);
            steps += 1;
            assert!(steps < 2_000, "viscous_damp failed to converge to ZERO");
        }
        assert_eq!(cell, ChiralDyadicCell64::ZERO);
    }

    #[test]
    fn besov_peak_norm_clamps_shift_and_never_overflows() {
        let extreme = ChiralDyadicCell64 {
            u_plus: [i32::MIN; 8],
            u_minus: [i32::MIN; 8],
        };
        let expected_s0 = 16u64 * (1u64 << 31);
        assert_eq!(extreme.besov_peak_norm(0), expected_s0);

        let expected_s2 = (0u32..8)
            .map(|n| (2u64 * (1u64 << 31)) << (2 * n))
            .sum::<u64>();
        assert_eq!(extreme.besov_peak_norm(2), expected_s2);
        // Any s_shift > 2 clamps cleanly to 2 without panic or bit truncation.
        assert_eq!(extreme.besov_peak_norm(3), expected_s2);
        assert_eq!(extreme.besov_peak_norm(10), expected_s2);
        assert_eq!(extreme.besov_peak_norm(u32::MAX), expected_s2);
    }

    #[test]
    fn hilbert_vs_banach_l1_gap_and_besov_surge_damping() {
        // 1. Exact Hilbert-vs-Banach gap: rotating (100_000, 0) by ~45 deg amplifies l^1 by ~sqrt(2)
        //    while preserving L^2 non-increase.
        let (rx, ry) = ChiralDyadicCell64::cayley_so2_q12(100_000, 0, 1697);
        let l1_before = ChiralDyadicCell64::ct_abs_u64(100_000);
        let l1_after = ChiralDyadicCell64::ct_abs_u64(rx) + ChiralDyadicCell64::ct_abs_u64(ry);
        assert!(l1_after > 140_000 && l1_after > l1_before);
        assert!((rx as i128).pow(2) + (ry as i128).pow(2) <= 100_000i128.pow(2));

        // 2. Inside full step(): with low nu_base_q12 = 1 and disabled surge cap, l^1 can
        //    transiently exceed initial peak (Hilbert-vs-Banach gap) while L^2 never increases.
        let seed_cell = ChiralDyadicCell64 {
            u_plus: [0, 0, 0, 0, 0, 0, 0, 8_000_000],
            u_minus: [2_000_000, 0, 0, 0, 0, 0, 0, 0],
        };
        let mut uncapped = seed_cell;
        let l1_init = uncapped.besov_peak_norm(0);
        let l2_init = uncapped.l2_energy_u128();
        uncapped.step(1, u64::MAX, 2048);
        assert!(uncapped.l2_energy_u128() <= l2_init);
        assert!(
            uncapped.besov_peak_norm(0) > l1_init,
            "expected transient Banach l^1 amplification when surge cap is disabled"
        );

        // 3. With active Besov cap, quadratic surge viscosity activates and contracts the peak!
        let mut capped = seed_cell;
        let cap = 2_000_000u64;
        capped.step(1, cap, 2048);
        assert!(capped.l2_energy_u128() <= l2_init);
        assert!(
            capped.besov_peak_norm(0) < l1_init,
            "expected Besov surge viscosity to contract l^1 peak below initial value"
        );
        assert!(capped.besov_peak_norm(0) < uncapped.besov_peak_norm(0));

        // 4. Multi-step L^2 non-increase across extreme initial states.
        let mut extreme = ChiralDyadicCell64 {
            u_plus: [
                i32::MIN,
                i32::MAX,
                -1_000_000,
                500_000,
                i32::MIN,
                123_456,
                -7,
                i32::MAX,
            ],
            u_minus: [
                i32::MAX,
                i32::MIN,
                777_777,
                -999_999,
                1,
                -1,
                i32::MIN,
                i32::MAX,
            ],
        };
        let mut phase = HelicalPhaseT2::new(13, 37);
        for _ in 0..200 {
            let e_before = extreme.l2_energy_u128();
            phase.step_winding(193, 389);
            extreme.step(4, 1_000_000, phase.pitch_q12());
            assert!(extreme.l2_energy_u128() <= e_before);
        }
    }

    #[test]
    fn helpers_chirality_and_injections_behave_cleanly() {
        let mut cell = ChiralDyadicCell64::ZERO;
        assert_eq!(cell.chirality_index_q16(), 0);
        assert_eq!(cell.homochiral_norm(0, 8), 0);
        assert_eq!(cell.heterochiral_norm(0, 8), 0);
        assert_eq!(cell.homochiral_norm(5, 3), 0);
        assert_eq!(cell.heterochiral_norm(10, 20), 0);

        cell.inject_homochiral(0, 10_000);
        cell.inject_homochiral(3, -5_000);
        cell.inject_homochiral(99, 1_000); // out-of-bounds is a safe no-op
        assert_eq!(cell.homochiral_norm(0, 4), 15_000);
        assert_eq!(cell.chirality_index_q16(), Q16_ONE);

        cell.inject_heterochiral(6, -15_000);
        cell.inject_heterochiral(8, 500); // out-of-bounds is a safe no-op
        assert_eq!(cell.heterochiral_norm(5, 8), 15_000);
        assert_eq!(cell.chirality_index_q16(), 0);

        let mut hetero_only = ChiralDyadicCell64::ZERO;
        hetero_only.inject_heterochiral(7, i32::MIN);
        hetero_only.inject_heterochiral(7, -100); // saturates cleanly at i32::MIN
        assert_eq!(hetero_only.u_minus[7], i32::MIN);
        assert_eq!(hetero_only.chirality_index_q16(), -Q16_ONE);
    }

    #[test]
    fn helical_phase_t2_exhaustive_triangular_wave_and_digest_perturbation() {
        // Exhaustive check across all 65,536 phase differences on T^2.
        for phi in 0u16..=u16::MAX {
            let p = HelicalPhaseT2::new(phi, 0);
            let q = p.pitch_q12();
            assert!(q <= 4096);
            let mirror = HelicalPhaseT2::new(0u16.wrapping_sub(phi), 0);
            assert_eq!(q, mirror.pitch_q12());
        }
        assert_eq!(HelicalPhaseT2::new(0, 0).pitch_q12(), 0);
        assert_eq!(HelicalPhaseT2::new(16_384, 0).pitch_q12(), 2048);
        assert_eq!(HelicalPhaseT2::new(32_768, 0).pitch_q12(), 4096);
        assert_eq!(HelicalPhaseT2::new(49_152, 0).pitch_q12(), 2048);
        assert_eq!(HelicalPhaseT2::new(1000, 1000).pitch_q12(), 0);

        // Wrapping modular winding step.
        let mut ph = HelicalPhaseT2::new(65_530, 65_535);
        ph.step_winding(10, 5);
        assert_eq!(ph, HelicalPhaseT2::new(4, 4));

        // Deterministic digest perturbation + empty/short slices + single-bit sensitivity.
        let digest = *blake3::hash(b"helical-toroid-phase-test").as_bytes();
        let mut a = HelicalPhaseT2::ZERO;
        let mut b = HelicalPhaseT2::ZERO;
        a.perturb_from_bytes(&digest);
        b.perturb_from_bytes(&digest);
        assert_eq!(a, b);

        // Flipping any byte in a 32-byte digest alters the phase.
        for byte_idx in 0..digest.len() {
            let mut mutated = digest;
            mutated[byte_idx] ^= 0x01;
            let mut c = HelicalPhaseT2::ZERO;
            c.perturb_from_bytes(&mutated);
            assert_ne!(a, c, "digest byte {byte_idx} failed to affect phase");
        }

        // Empty slice is a clean identity.
        let before = a;
        a.perturb_from_bytes(&[]);
        assert_eq!(a, before);
    }

    #[test]
    fn helical_torus_topology_validation_regularity_symmetry_and_coprimality() {
        // Reject n_peers < 5.
        for n in 0usize..5 {
            let peers: BTreeSet<u64> = (0..n as u64).collect();
            assert!(matches!(
                HelicalTorusTopology::new(&peers, 2),
                Err(HelicalTopologyError::InsufficientPeers { .. })
            ));
            assert!(matches!(
                HelicalTorusTopology::with_optimal_chord(&peers),
                Err(HelicalTopologyError::InsufficientPeers { .. })
            ));
            assert_eq!(select_optimal_coprime_chord(n), None);
        }

        // n = 6 has no coprime chord in 2..=4.
        let six: BTreeSet<u64> = (0..6).collect();
        assert_eq!(select_optimal_coprime_chord(6), None);
        assert!(matches!(
            HelicalTorusTopology::with_optimal_chord(&six),
            Err(HelicalTopologyError::NoCoprimeChordAvailable { n_peers: 6 })
        ));
        for q in 2..=4 {
            assert!(matches!(
                HelicalTorusTopology::new(&six, q),
                Err(HelicalTopologyError::ChordNotCoprime { .. })
            ));
        }

        // Out-of-range chords rejected.
        let seven: BTreeSet<u64> = (10..17).collect();
        assert!(matches!(
            HelicalTorusTopology::new(&seven, 1),
            Err(HelicalTopologyError::ChordOutOfRange { .. })
        ));
        assert!(matches!(
            HelicalTorusTopology::new(&seven, 6),
            Err(HelicalTopologyError::ChordOutOfRange { .. })
        ));

        // Verify 4-regularity, distinctness, symmetry, and Hamiltonian toroidal cycle across ring sizes.
        for n in [5usize, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 25, 32] {
            let peers: BTreeSet<u64> = (0..n as u64).map(|i| i * 7 + 100).collect();
            let topo = HelicalTorusTopology::with_optimal_chord(&peers)
                .expect("valid optimal coprime topology");
            assert_eq!(topo.len(), n);
            assert!(!topo.is_empty());
            let q = topo.chord_q();
            assert!(q >= 2 && q <= n - 2);
            assert_eq!(gcd_usize(n, q), 1);

            // Unknown peer returns None.
            assert_eq!(topo.all_neighbors(999_999), None);

            // Check every node's 4 neighbors.
            for &u in topo.peers() {
                let pol = topo.poloidal_neighbors(u).expect("poloidal");
                let tor = topo.toroidal_neighbors(u).expect("toroidal");
                let all = topo.all_neighbors(u).expect("all");
                assert_eq!(all, [pol[0], pol[1], tor[0], tor[1]]);

                let unique: BTreeSet<u64> = all.into_iter().collect();
                assert_eq!(unique.len(), 4, "4 distinct neighbors required for n={n}");
                assert!(!unique.contains(&u), "self-loop forbidden for n={n}");

                // Undirected symmetry for both poloidal and toroidal links.
                for &v in &pol {
                    let v_pol = topo.poloidal_neighbors(v).expect("v poloidal");
                    assert!(v_pol.contains(&u));
                }
                for &v in &tor {
                    let v_tor = topo.toroidal_neighbors(v).expect("v toroidal");
                    assert!(v_tor.contains(&u));
                }
            }

            // Coprimality guarantees +q chord walk visits every peer exactly once.
            let mut visited = BTreeSet::new();
            let mut cur = topo.peers()[0];
            for _ in 0..n {
                assert!(visited.insert(cur));
                cur = topo.toroidal_neighbors(cur).expect("toroidal")[0];
            }
            assert_eq!(visited.len(), n);
            assert_eq!(cur, topo.peers()[0]);
        }
    }
}
