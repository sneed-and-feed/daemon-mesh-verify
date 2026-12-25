#![forbid(unsafe_code)]
//! Unbounded Verus proofs for `mesh-oracle` deterministic integer median and
//! K-of-N inlier quorum aggregation, mirroring `crates/mesh-oracle/src/consensus.rs`.
//!
//! Proves directly on executable Rust:
//! 1. Bit-twiddling floor midpoint `(a & b) + ((a ^ b) >> 1)` never overflows across
//!    the entire `[i64::MIN, i64::MAX]` domain and equals exact mathematical
//!    `floor((a + b) / 2)`.
//! 2. Exact integer median over any non-empty sorted slice of `i64` values (odd or even
//!    length) never overflows and lies strictly within `[sorted[0], sorted[n - 1]]`.
//! 3. Every accepted `OracleQuorumReport` consensus value from `select_inlier_quorum`
//!    lies within `[min(inliers), max(inliers)]`, satisfies `inliers.len() >= quorum_k`,
//!    and satisfies `(max(inliers) - min(inliers)) <= max_dispersion` with zero overflow.

use vstd::prelude::*;

verus! {

/// Pure mathematical floor division by 2: `floor(s / 2)`.
pub open spec fn spec_floor_div2(s: int) -> int {
    if s >= 0 {
        s / 2
    } else if s % 2 == 0 {
        s / 2
    } else {
        (s - 1) / 2
    }
}

/// Pure mathematical sortedness predicate for `Seq<i64>`.
pub open spec fn spec_sorted_i64(s: Seq<i64>) -> bool {
    forall|i: int, j: int| 0 <= i <= j < s.len() ==> s[i] <= s[j]
}

/// Pure mathematical integer distance between two `i64` values (always non-negative, <= `u64::MAX`).
pub open spec fn spec_abs_diff_i64(a: i64, b: i64) -> nat {
    if a >= b {
        ((a as int) - (b as int)) as nat
    } else {
        ((b as int) - (a as int)) as nat
    }
}

/// Pure mathematical median (floor midpoint for even length) of a non-empty sorted sequence.
pub open spec fn spec_median_floor_sorted(s: Seq<i64>) -> int
    recommends
        s.len() > 0,
{
    let n = s.len();
    if n % 2 == 0 {
        spec_floor_div2((s[(n / 2 - 1) as int] as int) + (s[(n / 2) as int] as int))
    } else {
        s[(n / 2) as int] as int
    }
}

/// Verified consensus summary mirroring an accepted `ScaledInt` `OracleQuorumReport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleConsensusSummary {
    pub left: usize,
    pub right: usize,
    pub inlier_count: usize,
    pub min_inlier: i64,
    pub max_inlier: i64,
    pub dispersion: u64,
    pub consensus_value: i64,
}

// ---------------------------------------------------------------------------
// Bit-vector isolation lemmas (discharged directly in QF_BV)
// ---------------------------------------------------------------------------

/// Proves that for ALL `a, b: i64`, `(a & b) + ((a ^ b) >> 1)` fits in `[i64::MIN, i64::MAX]`
/// and satisfies the exact floor-midpoint bracket `2*m <= a + b <= 2*m + 1`.
proof fn lemma_midpoint_floor_bv(a: i64, b: i64)
    ensures
        i64::MIN as int <= ((a & b) as int) + (((a ^ b) >> 1i64) as int) <= i64::MAX as int,
        2 * (((a & b) as int) + (((a ^ b) >> 1i64) as int)) <= (a as int) + (b as int),
        (a as int) + (b as int) <= 2 * (((a & b) as int) + (((a ^ b) >> 1i64) as int)) + 1,
{
    let c: i64 = a & b;
    let x: i64 = (a ^ b) >> 1i64;
    assert(
        (i64::MIN as i128) <= (c as i128) + (x as i128)
            && (c as i128) + (x as i128) <= (i64::MAX as i128)
    ) by (bit_vector)
        requires
            c == (a & b),
            x == ((a ^ b) >> 1i64),
    ;

    let m: i64 = ((c as i128) + (x as i128)) as i64;
    assert(
        (m as i128) + (m as i128) <= (a as i128) + (b as i128)
            && (a as i128) + (b as i128) <= (m as i128) + (m as i128) + 1i128
    ) by (bit_vector)
        requires
            c == (a & b),
            x == ((a ^ b) >> 1i64),
            m == ((c as i128) + (x as i128)) as i64,
    ;
}

/// Proves that `2 * m <= s <= 2 * m + 1` uniquely characterizes `m == spec_floor_div2(s)`.
proof fn lemma_floor_div2_unique(s: int, m: int)
    requires
        2 * m <= s <= 2 * m + 1,
    ensures
        m == spec_floor_div2(s),
{
    // Linear integer arithmetic discharges both even/odd and positive/negative cases.
}

/// Proves unsigned difference `(b.wrapping_sub(a) as u64)` equals `b - a` when `a <= b`.
proof fn lemma_i64_ordered_diff_bv(a: i64, b: i64)
    requires
        a <= b,
    ensures
        ((b.wrapping_sub(a) as u64) as int) == (b as int) - (a as int),
{
    assert(a <= b ==> ((b.wrapping_sub(a) as u64) as i128) == (b as i128) - (a as i128))
        by (bit_vector);
}

// ---------------------------------------------------------------------------
// Executable Verified Functions
// ---------------------------------------------------------------------------

/// Overflow-free bit-twiddling floor midpoint for all `a, b in [i64::MIN, i64::MAX]`.
///
/// Computes `(a & b) + ((a ^ b) >> 1)` with zero arithmetic overflow and exact
/// equivalence to mathematical `floor((a + b) / 2)`.
pub fn midpoint_floor_i64(a: i64, b: i64) -> (m: i64)
    ensures
        (m as int) == spec_floor_div2((a as int) + (b as int)),
        2 * (m as int) <= (a as int) + (b as int) <= 2 * (m as int) + 1,
        a <= b ==> a <= m <= b,
        b <= a ==> b <= m <= a,
{
    proof {
        lemma_midpoint_floor_bv(a, b);
    }
    let common: i64 = a & b;
    let half_xor: i64 = (a ^ b) >> 1i64;
    let m: i64 = common + half_xor;
    proof {
        lemma_floor_div2_unique((a as int) + (b as int), m as int);
    }
    m
}

/// Overflow-free absolute difference between two `i64` values returning `u64`,
/// mirroring `i64::abs_diff` across `[i64::MIN, i64::MAX]`.
pub fn abs_diff_i64(a: i64, b: i64) -> (d: u64)
    ensures
        (d as nat) == spec_abs_diff_i64(a, b),
{
    if a <= b {
        proof {
            lemma_i64_ordered_diff_bv(a, b);
        }
        b.wrapping_sub(a) as u64
    } else {
        proof {
            lemma_i64_ordered_diff_bv(b, a);
        }
        a.wrapping_sub(b) as u64
    }
}

/// Overflow-free exact integer median over a non-empty sorted `i64` slice using
/// [`midpoint_floor_i64`] on even lengths.
pub fn median_floor_sorted_i64(sorted: &[i64]) -> (med: i64)
    requires
        sorted@.len() > 0,
        spec_sorted_i64(sorted@),
    ensures
        (med as int) == spec_median_floor_sorted(sorted@),
        sorted@[0] <= med <= sorted@[sorted@.len() - 1],
{
    let n = sorted.len();
    let half = n / 2;
    if n % 2 == 0 {
        let lo = sorted[half - 1];
        let hi = sorted[half];
        assert(sorted@[0] <= lo);
        assert(lo <= hi);
        assert(hi <= sorted@[n - 1]);
        midpoint_floor_i64(lo, hi)
    } else {
        let mid = sorted[half];
        assert(sorted@[0] <= mid <= sorted@[n - 1]);
        mid
    }
}

/// Overflow-free exact integer median over a contiguous sorted subslice `sorted[left..=right]`.
pub fn median_floor_subslice_i64(sorted: &[i64], left: usize, right: usize) -> (med: i64)
    requires
        left <= right,
        right < sorted@.len(),
        spec_sorted_i64(sorted@),
    ensures
        sorted@[left as int] <= med <= sorted@[right as int],
        (med as int) == spec_median_floor_sorted(sorted@.subrange(left as int, (right + 1) as int)),
{
    let n = sorted.len();
    assert(right < n);
    let len = (right - left) + 1;
    let half = len / 2;
    let sub: Ghost<Seq<i64>> = Ghost(sorted@.subrange(left as int, (right + 1) as int));
    if len % 2 == 0 {
        let lo = sorted[left + half - 1];
        let hi = sorted[left + half];
        proof {
            assert(sub@.len() == len);
            assert(sub@[(half - 1) as int] == lo);
            assert(sub@[half as int] == hi);
            assert(sorted@[left as int] <= lo);
            assert(lo <= hi);
            assert(hi <= sorted@[right as int]);
        }
        midpoint_floor_i64(lo, hi)
    } else {
        let mid = sorted[left + half];
        proof {
            assert(sub@.len() == len);
            assert(sub@[half as int] == mid);
            assert(sorted@[left as int] <= mid <= sorted@[right as int]);
        }
        mid
    }
}

/// Select the largest contiguous inlier cluster bracketing the anchor median with
/// `inlier_count >= quorum_k` and `max_inlier - min_inlier <= max_dispersion`,
/// mirroring `mesh_oracle::consensus::aggregate_quorum_report` for `ScaledInt`.
pub fn select_inlier_quorum(
    sorted: &[i64],
    quorum_k: usize,
    max_dispersion: u64,
) -> (res: Option<OracleConsensusSummary>)
    requires
        spec_sorted_i64(sorted@),
    ensures
        quorum_k == 0 || sorted@.len() < quorum_k ==> res.is_none(),
        match res {
            None => true,
            Some(rep) => {
                rep.left <= rep.right
                    && rep.right < sorted@.len()
                    && rep.inlier_count == (rep.right - rep.left) + 1
                    && rep.inlier_count >= quorum_k
                    && quorum_k >= 1
                    && rep.min_inlier == sorted@[rep.left as int]
                    && rep.max_inlier == sorted@[rep.right as int]
                    && rep.min_inlier <= rep.consensus_value <= rep.max_inlier
                    && (rep.dispersion as int) == (rep.max_inlier as int) - (rep.min_inlier as int)
                    && rep.dispersion <= max_dispersion
                    && (forall|k: int|
                        rep.left <= k <= rep.right
                            ==> rep.min_inlier <= (#[trigger] sorted@[k]) <= rep.max_inlier)
            },
        },
{
    if quorum_k == 0 || sorted.len() < quorum_k {
        return None;
    }

    let n = sorted.len();
    let anchor_median = median_floor_sorted_i64(sorted);

    let mut best_found = false;
    let mut best_left: usize = 0;
    let mut best_right: usize = 0;
    let mut best_disp: u64 = 0;

    let mut left: usize = 0;
    while left < n
        invariant
            n == sorted@.len(),
            1 <= quorum_k <= n,
            spec_sorted_i64(sorted@),
            left <= n,
            best_found ==> (
                best_left <= best_right
                    && best_right < n
                    && (best_right - best_left) + 1 >= quorum_k
                    && (best_disp as int)
                        == (sorted@[best_right as int] as int) - (sorted@[best_left as int] as int)
                    && best_disp <= max_dispersion
            ),
        decreases n - left,
    {
        if sorted[left] > anchor_median {
            break;
        }
        if left > n - quorum_k {
            break;
        }
        let mut right: usize = left + (quorum_k - 1);
        while right < n
            invariant
                n == sorted@.len(),
                1 <= quorum_k <= n,
                spec_sorted_i64(sorted@),
                left <= n - quorum_k,
                left + (quorum_k - 1) <= right <= n,
                best_found ==> (
                    best_left <= best_right
                        && best_right < n
                        && (best_right - best_left) + 1 >= quorum_k
                        && (best_disp as int)
                            == (sorted@[best_right as int] as int) - (sorted@[best_left as int] as int)
                        && best_disp <= max_dispersion
                ),
            decreases n - right,
        {
            if sorted[right] < anchor_median {
                right = right + 1;
                continue;
            }
            let disp = abs_diff_i64(sorted[right], sorted[left]);
            if disp > max_dispersion {
                break;
            }
            let cur_len = (right - left) + 1;
            let is_better = if !best_found {
                true
            } else {
                let b_len = (best_right - best_left) + 1;
                cur_len > b_len || (cur_len == b_len && disp < best_disp)
            };
            if is_better {
                best_found = true;
                best_left = left;
                best_right = right;
                best_disp = disp;
            }
            right = right + 1;
        }
        left = left + 1;
    }

    if !best_found {
        return None;
    }

    let consensus_value = median_floor_subslice_i64(sorted, best_left, best_right);
    let min_inlier = sorted[best_left];
    let max_inlier = sorted[best_right];
    Some(OracleConsensusSummary {
        left: best_left,
        right: best_right,
        inlier_count: (best_right - best_left) + 1,
        min_inlier,
        max_inlier,
        dispersion: best_disp,
        consensus_value,
    })
}

/// Top-level theorem required by Blueprint 4A:
/// 1. For all `a, b in [i64::MIN, i64::MAX]`, `(a & b) + ((a ^ b) >> 1)` equals
///    `floor((a + b) / 2)` with zero overflow and stays inside `[min(a, b), max(a, b)]`.
/// 2. Every accepted `OracleQuorumReport` consensus value from `select_inlier_quorum`
///    lies inside `[min(inliers), max(inliers)]` with `max - min <= max_dispersion`.
pub fn verify_integer_median_no_overflow_and_bounded(
    a: i64,
    b: i64,
    sorted: &[i64],
    quorum_k: usize,
    max_dispersion: u64,
) -> (res: (i64, Option<OracleConsensusSummary>))
    requires
        spec_sorted_i64(sorted@),
    ensures
        (res.0 as int) == spec_floor_div2((a as int) + (b as int)),
        (a <= b ==> a <= res.0 <= b) && (b <= a ==> b <= res.0 <= a),
        match res.1 {
            None => true,
            Some(rep) => {
                rep.min_inlier <= rep.consensus_value <= rep.max_inlier
                    && (rep.max_inlier as int) - (rep.min_inlier as int) <= max_dispersion as int
                    && rep.inlier_count >= quorum_k
                    && quorum_k >= 1
            },
        },
{
    let mid = midpoint_floor_i64(a, b);
    let summary = select_inlier_quorum(sorted, quorum_k, max_dispersion);
    (mid, summary)
}

} // verus!
