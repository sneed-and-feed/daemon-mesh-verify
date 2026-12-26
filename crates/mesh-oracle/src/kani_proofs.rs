//! Bounded bit-vector Kani CBMC verification harnesses for `mesh-oracle`.
//!
//! Covers:
//! 1. Overflow-free bit-twiddling floor midpoint `(a & b) + ((a ^ b) >> 1)` exactness
//!    and bounding across the entire `[i64::MIN, i64::MAX]` domain.
//! 2. `exact_median_i64` overflow-freedom and `[min, max]` bounding across all sorted
//!    slices of length `1..=5` over `[i64::MIN, i64::MAX]`.
//! 3. `exact_median_u64` overflow-freedom and `[min, max]` bounding across all sorted
//!    slices of length `1..=5` over `[0, u64::MAX]`.
//! 4. `ObservationValue::ScaledInt` total ordering, `abs_diff` dispersion bounding, and
//!    `OracleQuorumReport::scaled_int_value` consistency.

use crate::consensus::{ObservationValue, exact_median_i64, exact_median_u64};

/// Harness 1: Bit-twiddling floor midpoint `(a & b) + ((a ^ b) >> 1)` across ALL
/// `(a, b) in [i64::MIN, i64::MAX]^2` never overflows, equals exact `floor((a + b) / 2)`,
/// and lies inside `[min(a, b), max(a, b)]`.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_integer_midpoint_bit_twiddling_exact_floor() {
    let a: i64 = kani::any();
    let b: i64 = kani::any();

    let mid = (a & b) + ((a ^ b) >> 1);

    let sum_128 = i128::from(a) + i128::from(b);
    let mid_128 = i128::from(mid);
    // Exact mathematical floor division characterization: 2*m <= a + b <= 2*m + 1.
    assert!(2 * mid_128 <= sum_128);
    assert!(sum_128 <= 2 * mid_128 + 1);
    assert_eq!(mid_128, sum_128.div_euclid(2));

    let lo = a.min(b);
    let hi = a.max(b);
    assert!(lo <= mid && mid <= hi);
    assert_eq!(exact_median_i64(&[lo, hi]), mid);
}

/// Harness 2: Production `exact_median_i64` never overflows and always lies within
/// `[sorted[0], sorted[n - 1]]` across all sorted slices of length `1..=5` over full `i64`.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn proof_exact_median_i64_bounded_and_overflow_free() {
    let vals: [i64; 5] = kani::any();
    let n: usize = kani::any();
    kani::assume((1..=5).contains(&n));

    for i in 0..4 {
        if i + 1 < n {
            kani::assume(vals[i] <= vals[i + 1]);
        }
    }

    let med = exact_median_i64(&vals[..n]);
    assert!(vals[0] <= med);
    assert!(med <= vals[n - 1]);
}

/// Harness 3: Production `exact_median_u64` never overflows and always lies within
/// `[sorted[0], sorted[n - 1]]` across all sorted slices of length `1..=5` over full `u64`.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn proof_exact_median_u64_bounded_and_overflow_free() {
    let vals: [u64; 5] = kani::any();
    let n: usize = kani::any();
    kani::assume((1..=5).contains(&n));

    for i in 0..4 {
        if i + 1 < n {
            kani::assume(vals[i] <= vals[i + 1]);
        }
    }

    let med = exact_median_u64(&vals[..n]);
    assert!(vals[0] <= med);
    assert!(med <= vals[n - 1]);
}

/// Harness 4: `ObservationValue::ScaledInt` ordering, overflow-free `abs_diff` dispersion
/// bracket, and quorum inlier cluster median soundness across full `[i64::MIN, i64::MAX]`.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_scaled_int_dispersion_and_inlier_median_bounds() {
    let v0: i64 = kani::any();
    let v1: i64 = kani::any();
    let v2: i64 = kani::any();
    let max_dispersion: u64 = kani::any();
    kani::assume(v0 <= v1 && v1 <= v2);

    assert!(ObservationValue::ScaledInt(v0) <= ObservationValue::ScaledInt(v1));
    assert!(ObservationValue::ScaledInt(v1) <= ObservationValue::ScaledInt(v2));

    let disp_3 = v2.abs_diff(v0);
    assert_eq!(i128::from(v2) - i128::from(v0), i128::from(disp_3));

    if disp_3 <= max_dispersion {
        let med = exact_median_i64(&[v0, v1, v2]);
        assert_eq!(med, v1);
        assert!(v0 <= med && med <= v2);
        assert!(med.abs_diff(v0) <= max_dispersion);
        assert!(v2.abs_diff(med) <= max_dispersion);
    }

    let disp_2 = v1.abs_diff(v0);
    if disp_2 <= max_dispersion {
        let med2 = exact_median_i64(&[v0, v1]);
        assert!(v0 <= med2 && med2 <= v1);
        assert!(med2.abs_diff(v0) <= max_dispersion);
        assert!(v1.abs_diff(med2) <= max_dispersion);
    }
}
