#![forbid(unsafe_code)]
//! Unbounded Verus proofs for the 64-byte-aligned 8-shell Littlewood-Paley
//! chiral dyadic cascade (`ChiralDyadicCell64`), branchless hardware-constant-time
//! signed division (`ct_sdiv_q32`), rational Cayley `SO(2)` rotor (`cayley_so2_q12`),
//! discrete Besov `B^s_{infty,1}` Banach viscous decay (`viscous_damp` / `step`),
//! and 4-regular twisted-torus topology (`helical_torus_neighbors`).
//!
//! Proves directly on executable Rust with zero proof bypasses:
//! 1. `ct_sdiv_q32(num, denom)` has zero arithmetic overflow and computes the exact
//!    truncating signed quotient `num / denom` for `denom in [16_777_216, 33_554_432]`
//!    and `|num| < denom * 2^32`.
//! 2. `cayley_so2_q12(x, y, w_q12)` has zero `i64`/`i32` overflow across ALL
//!    `(x, y, w_q12): (i32, i32, i32)`, satisfies the exact integer ring identity
//!    `(s2 - w^2)^2 + (8192*w)^2 == (s2 + w^2)^2`, and preserves unbounded `L^2`
//!    energy `(nx as int)^2 + (ny as int)^2 <= (x as int)^2 + (y as int)^2`.
//! 3. `viscous_damp(nu_q12)` with `nu_q12 > 0` strictly decreases `besov_peak_norm(0)`
//!    whenever `besov_peak_norm(0) > 0` (and stays `0` at `0`), and full `step()`
//!    monotonically preserves `L^2` energy non-increase across all 8 chiral shells.
//! 4. `helical_torus_neighbors(n_peers, q, idx)` for `n_peers >= 5`,
//!    `2 <= q <= n_peers - 2`, `2 * q != n_peers` (guaranteed whenever
//!    `gcd(n_peers, q) == 1`), and `idx < n_peers` returns 4 strictly distinct,
//!    in-bounds neighbor indices `!= idx` matching `(±1 mod N, ±q mod N)`.

use vstd::prelude::*;

verus! {

// ===========================================================================
// 1. Pure Mathematical Specifications
// ===========================================================================

/// Exact mathematical absolute value on `int`.
pub open spec fn spec_abs_int(x: int) -> int {
    if x >= 0 { x } else { -x }
}

/// Exact integer clamping to `[lo, hi]`.
pub open spec fn spec_clamp_int(v: int, lo: int, hi: int) -> int {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// Exact mathematical truncating-toward-zero signed integer division `a / b` (`b > 0`).
pub open spec fn spec_trunc_div(a: int, b: int) -> int
    recommends
        b > 0,
{
    if a >= 0 {
        a / b
    } else {
        -((-a) / b)
    }
}

/// Exact power of two `2^k`.
pub open spec fn spec_pow2(k: nat) -> nat
    decreases k,
{
    if k == 0 {
        1
    } else {
        2 * spec_pow2((k - 1) as nat)
    }
}

/// Named multiplication trigger wrapper for existential divisibility.
pub open spec fn spec_mul(a: int, b: int) -> int {
    a * b
}

/// Divisibility predicate `d | n` for positive `d`.
pub open spec fn spec_divides(d: int, n: int) -> bool {
    d > 0 && exists|k: int| (#[trigger] spec_mul(k, d)) == n
}

/// Per-shell `l^1` magnitude `|u_n^+| + |u_n^-|`.
pub open spec fn spec_shell_l1(up: Seq<i32>, um: Seq<i32>, n: int) -> int
    recommends
        0 <= n < up.len(),
        0 <= n < um.len(),
{
    spec_abs_int(up[n] as int) + spec_abs_int(um[n] as int)
}

/// Prefix sum of the discrete Besov `B^s_{infty,1}` norm over shells `0..k`.
pub open spec fn spec_besov_prefix(up: Seq<i32>, um: Seq<i32>, s: nat, k: nat) -> int
    recommends
        k <= up.len(),
        k <= um.len(),
    decreases k,
{
    if k == 0 {
        0
    } else {
        let idx: int = (k - 1) as int;
        spec_besov_prefix(up, um, s, (k - 1) as nat)
            + spec_shell_l1(up, um, idx) * (spec_pow2(s * (idx as nat)) as int)
    }
}

/// Full 8-shell discrete Besov `B^s_{infty,1}` peak norm with `s = min(s_shift, 2)`.
pub open spec fn spec_besov_norm(cell: ChiralDyadicCell64, s_shift: u32) -> int {
    let s: nat = if s_shift > 2 { 2 } else { s_shift as nat };
    spec_besov_prefix(cell.u_plus@, cell.u_minus@, s, 8)
}

/// Prefix sum of exact squared `L^2` energy over shells `0..k`.
pub open spec fn spec_l2_prefix(up: Seq<i32>, um: Seq<i32>, k: nat) -> int
    recommends
        k <= up.len(),
        k <= um.len(),
    decreases k,
{
    if k == 0 {
        0
    } else {
        let idx: int = (k - 1) as int;
        spec_l2_prefix(up, um, (k - 1) as nat)
            + (up[idx] as int) * (up[idx] as int)
            + (um[idx] as int) * (um[idx] as int)
    }
}

/// Total exact `L^2` energy across all 16 chiral dyadic lanes.
pub open spec fn spec_l2_energy(cell: ChiralDyadicCell64) -> int {
    spec_l2_prefix(cell.u_plus@, cell.u_minus@, 8)
}

// ===========================================================================
// 2. Bit-Vector, Nonlinear Algebra, and Prefix-Sum Isolation Lemmas
// ===========================================================================

/// Inductive shift-to-power-of-two equivalence without BV multiplication.
proof fn lemma_u64_shl_eq_mul(v: u64, shift: u32)
    requires
        shift < 64u32,
        (v as int) * (spec_pow2(shift as nat) as int) < 9_223_372_036_854_775_808int,
    ensures
        ((v << shift) as int) == (v as int) * (spec_pow2(shift as nat) as int),
        (v << shift) < 9_223_372_036_854_775_808u64,
    decreases shift,
{
    if shift == 0u32 {
        assert((v << 0u32) == v) by (bit_vector);
        assert(spec_pow2(0nat) == 1nat);
        assert((v as int) * 1int == (v as int));
    } else {
        let prev: u32 = (shift - 1u32) as u32;
        let p: nat = spec_pow2(prev as nat);
        assert(spec_pow2(shift as nat) == 2 * p);
        assert((v as int) * (p as int) < 4_611_686_018_427_387_904int)
            by (nonlinear_arith)
            requires
                (v as int) * ((2 * p) as int) < 9_223_372_036_854_775_808int,
        ;
        lemma_u64_shl_eq_mul(v, prev);
        let prev_val: u64 = v << prev;
        assert(prev_val < 4_611_686_018_427_387_904u64);
        assert(
            ((v << shift) as u128) == (prev_val as u128) + (prev_val as u128)
                && (v << shift) < 9_223_372_036_854_775_808u64
        ) by (bit_vector)
            requires
                1u32 <= shift < 64u32,
                prev == (shift - 1u32) as u32,
                prev_val == (v << prev),
                prev_val < 4_611_686_018_427_387_904u64,
        ;
        assert(((v << shift) as int) == (prev_val as int) + (prev_val as int));
        assert((prev_val as int) + (prev_val as int) == (v as int) * ((2 * p) as int))
            by (nonlinear_arith)
            requires
                (prev_val as int) == (v as int) * (p as int),
        ;
    }
}

/// Monotonicity and positivity of `spec_pow2`.
proof fn lemma_pow2_mono(a: nat, b: nat)
    requires
        a <= b,
    ensures
        1 <= spec_pow2(a) <= spec_pow2(b),
    decreases b,
{
    if b == 0 {
        assert(a == 0);
    } else if a == b {
        lemma_pow2_mono((b - 1) as nat, (b - 1) as nat);
    } else {
        lemma_pow2_mono(a, (b - 1) as nat);
    }
}

/// Exact power-of-two upper bounds for `k <= 32`.
proof fn lemma_pow2_bounds(k: nat)
    requires
        k <= 32,
    ensures
        1 <= spec_pow2(k) <= 4_294_967_296nat,
        k == 32 ==> spec_pow2(k) == 4_294_967_296nat,
        k <= 14 ==> spec_pow2(k) <= 16_384nat,
{
    assert(spec_pow2(14) == 16_384nat) by (compute_only);
    assert(spec_pow2(32) == 4_294_967_296nat) by (compute_only);
    lemma_pow2_mono(k, 32);
    if k <= 14 {
        lemma_pow2_mono(k, 14);
    }
}

/// Branchless absolute value of `x: i32` widened to `i64`: `((v ^ m) - m) == |x|`.
proof fn lemma_ct_abs_i32_bv(x: i32)
    ensures
        ({
            let v: i64 = x as i64;
            let m: i64 = v >> 63i64;
            let xm: i64 = v ^ m;
            i64::MIN as int <= (xm as int) - (m as int) <= i64::MAX as int
                && 0 <= (xm as int) - (m as int) <= 2_147_483_648int
                && ((xm as int) - (m as int)) == spec_abs_int(x as int)
        }),
{
    let v: i64 = x as i64;
    let m: i64 = v >> 63i64;
    let xm: i64 = v ^ m;
    assert(
        (v >= 0i64 ==> (m == 0i64 && xm == v && ((xm as i128) - (m as i128) == (v as i128))))
            && (v < 0i64 ==> (m == -1i64 && ((xm as i128) - (m as i128) == -(v as i128))))
            && (0i128 <= (xm as i128) - (m as i128)
                && (xm as i128) - (m as i128) <= 2_147_483_648i128)
    ) by (bit_vector)
        requires
            v == (x as i64),
            m == (v >> 63i64),
            xm == (v ^ m),
    ;
}

/// Branchless absolute value of bounded `num: i64` (`num > i64::MIN`).
proof fn lemma_ct_abs_i64_bv(num: i64)
    requires
        num > i64::MIN,
    ensures
        ({
            let sign: i64 = num >> 63i64;
            let xs: i64 = num ^ sign;
            i64::MIN as int <= (xs as int) - (sign as int) <= i64::MAX as int
                && 0 <= (xs as int) - (sign as int)
                && ((xs as int) - (sign as int)) == spec_abs_int(num as int)
                && (num >= 0i64 ==> sign == 0i64)
                && (num < 0i64 ==> sign == -1i64)
        }),
{
    let sign: i64 = num >> 63i64;
    let xs: i64 = num ^ sign;
    assert(
        (num >= 0i64 ==> (sign == 0i64 && xs == num && ((xs as i128) - (sign as i128) == (num as i128))))
            && (num < 0i64 ==> (sign == -1i64 && ((xs as i128) - (sign as i128) == -(num as i128))))
            && (0i128 <= (xs as i128) - (sign as i128)
                && (xs as i128) - (sign as i128) <= (i64::MAX as i128))
    ) by (bit_vector)
        requires
            num > i64::MIN,
            sign == (num >> 63i64),
            xs == (num ^ sign),
    ;
}

/// Branchless sign re-application for `qi in [0, 2^32 - 1]` and `sign in {0, -1}`.
proof fn lemma_ct_apply_sign_bv(qi: i64, sign: i64)
    requires
        0i64 <= qi <= 4_294_967_295i64,
        sign == 0i64 || sign == -1i64,
    ensures
        ({
            let xs: i64 = qi ^ sign;
            i64::MIN as int <= (xs as int) - (sign as int) <= i64::MAX as int
                && (sign == 0i64 ==> (xs as int) - (sign as int) == (qi as int))
                && (sign == -1i64 ==> (xs as int) - (sign as int) == -(qi as int))
        }),
{
    let xs: i64 = qi ^ sign;
    assert(
        (sign == 0i64 ==> (xs == qi && ((xs as i128) - (sign as i128) == (qi as i128))))
            && (sign == -1i64 ==> ((xs as i128) - (sign as i128) == -(qi as i128)))
            && ((i64::MIN as i128) <= (xs as i128) - (sign as i128)
                && (xs as i128) - (sign as i128) <= (i64::MAX as i128))
    ) by (bit_vector)
        requires
            0i64 <= qi <= 4_294_967_295i64,
            sign == 0i64 || sign == -1i64,
            xs == (qi ^ sign),
    ;
}

/// Branchless truncating-toward-zero division by 4096 across ALL `prod: i64`.
proof fn lemma_ct_div_pow2_12_bv(prod: i64)
    ensures
        ({
            let bias: i64 = (prod >> 63i64) & 4095i64;
            let sum_i128: int = (prod as int) + (bias as int);
            let q: i64 = (prod.wrapping_add(bias)) >> 12i64;
            i64::MIN as int <= sum_i128 <= i64::MAX as int
                && (prod >= 0i64 ==> (0 <= (prod as int) - (q as int) * 4096int
                    && (prod as int) - (q as int) * 4096int < 4096int))
                && (prod < 0i64 ==> (-4096int < (prod as int) - (q as int) * 4096int
                    && (prod as int) - (q as int) * 4096int <= 0))
        }),
{
    let bias: i64 = (prod >> 63i64) & 4095i64;
    let sum: i64 = prod.wrapping_add(bias);
    let q: i64 = sum >> 12i64;
    assert(
        ((i64::MIN as i128) <= (prod as i128) + (bias as i128)
            && (prod as i128) + (bias as i128) <= (i64::MAX as i128))
            && ((sum as i128) == (prod as i128) + (bias as i128))
            && (prod >= 0i64 ==> (0i128 <= (prod as i128) - ((q as i128) << 12i128)
                && (prod as i128) - ((q as i128) << 12i128) < 4096i128))
            && (prod < 0i64 ==> (-4096i128 < (prod as i128) - ((q as i128) << 12i128)
                && (prod as i128) - ((q as i128) << 12i128) <= 0i128))
            && (((q as i128) << 12i128) == (q as i128) * 4096i128)
    ) by (bit_vector)
        requires
            bias == ((prod >> 63i64) & 4095i64),
            sum == prod.wrapping_add(bias),
            q == (sum >> 12i64),
    ;
}

/// Uniqueness of Euclidean quotient characterizing `spec_trunc_div(a, b)`.
proof fn lemma_trunc_div_unique(a: int, b: int, q: int)
    requires
        b > 0,
        a >= 0 ==> (0 <= a - q * b && a - q * b < b),
        a < 0 ==> (-b < a - q * b && a - q * b <= 0),
    ensures
        q == spec_trunc_div(a, b),
{
    if a >= 0 {
        assert(q == a / b) by (nonlinear_arith)
            requires
                b > 0,
                a >= 0,
                0 <= a - q * b,
                a - q * b < b,
        ;
    } else {
        let neg_a: int = -a;
        let neg_q: int = -q;
        assert(0 <= neg_a - neg_q * b && neg_a - neg_q * b < b) by (nonlinear_arith)
            requires
                a < 0,
                -b < a - q * b,
                a - q * b <= 0,
                neg_a == -a,
                neg_q == -q,
        ;
        assert(neg_q == neg_a / b) by (nonlinear_arith)
            requires
                b > 0,
                neg_a > 0,
                0 <= neg_a - neg_q * b,
                neg_a - neg_q * b < b,
        ;
    }
}

/// One branchless shift-subtract step of `ct_sdiv_q32` (pure QF_BV, zero BV multiply).
proof fn lemma_ct_sdiv_step_bv(rem: u64, shifted_d: u64, q: u64, bit: u32)
    requires
        rem < 9_223_372_036_854_775_808u64,
        shifted_d < 9_223_372_036_854_775_808u64,
        bit < 32u32,
        q < 4_294_967_296u64,
        (q & (1u64 << ((bit + 1u32) as u32)).wrapping_sub(1u64)) == 0u64,
    ensures
        ({
            let borrow: u64 = (rem.wrapping_sub(shifted_d)) >> 63u64;
            let keep: u64 = 1u64.wrapping_sub(borrow);
            let mask: u64 = 0u64.wrapping_sub(keep);
            let new_rem: u64 = rem.wrapping_sub(shifted_d & mask);
            let new_q: u64 = q | (keep << bit);
            borrow <= 1u64
                && (keep as int) == 1int - (borrow as int)
                && (rem >= shifted_d ==> (borrow == 0u64 && keep == 1u64
                    && new_rem == rem - shifted_d && new_q == q + (1u64 << bit)))
                && (rem < shifted_d ==> (borrow == 1u64 && keep == 0u64
                    && new_rem == rem && new_q == q))
                && new_q < 4_294_967_296u64
                && (new_q & (1u64 << bit).wrapping_sub(1u64)) == 0u64
        }),
{
    let borrow: u64 = (rem.wrapping_sub(shifted_d)) >> 63u64;
    let keep: u64 = 1u64.wrapping_sub(borrow);
    let mask: u64 = 0u64.wrapping_sub(keep);
    let new_rem: u64 = rem.wrapping_sub(shifted_d & mask);
    let new_q: u64 = q | (keep << bit);
    let hi_mask: u64 = (1u64 << ((bit + 1u32) as u32)).wrapping_sub(1u64);
    let lo_mask: u64 = (1u64 << bit).wrapping_sub(1u64);
    assert(
        borrow <= 1u64
            && ((rem >= shifted_d) ==> (borrow == 0u64 && keep == 1u64
                && new_rem == rem.wrapping_sub(shifted_d)
                && new_q == q.wrapping_add(1u64 << bit)
                && ((q as u128) + ((1u64 << bit) as u128) == (new_q as u128))))
            && ((rem < shifted_d) ==> (borrow == 1u64 && keep == 0u64
                && new_rem == rem && new_q == q))
            && new_q < 4_294_967_296u64
            && (new_q & lo_mask) == 0u64
    ) by (bit_vector)
        requires
            rem < 9_223_372_036_854_775_808u64,
            shifted_d < 9_223_372_036_854_775_808u64,
            bit < 32u32,
            q < 4_294_967_296u64,
            hi_mask == (1u64 << ((bit + 1u32) as u32)).wrapping_sub(1u64),
            lo_mask == (1u64 << bit).wrapping_sub(1u64),
            (q & hi_mask) == 0u64,
            borrow == (rem.wrapping_sub(shifted_d)) >> 63u64,
            keep == 1u64.wrapping_sub(borrow),
            mask == 0u64.wrapping_sub(keep),
            new_rem == rem.wrapping_sub(shifted_d & mask),
            new_q == (q | (keep << bit)),
    ;
}

/// Exact integer ring identity of the rational Cayley `SO(2)` parameterization:
/// `(4096^2 - w^2)^2 + (8192*w)^2 == (4096^2 + w^2)^2`.
pub proof fn lemma_cayley_ring_identity(w: int)
    ensures
        ({
            let s2: int = 16_777_216;
            let ww: int = w * w;
            let n1: int = s2 - ww;
            let n2: int = 8192 * w;
            let denom: int = s2 + ww;
            n1 * n1 + n2 * n2 == denom * denom
        }),
{
    let s2: int = 16_777_216;
    let ww: int = w * w;
    let n1: int = s2 - ww;
    let n2: int = 8192 * w;
    let denom: int = s2 + ww;
    assert(n1 * n1 + n2 * n2 == denom * denom) by (nonlinear_arith)
        requires
            s2 == 16_777_216,
            ww == w * w,
            n1 == s2 - ww,
            n2 == 8192 * w,
            denom == s2 + ww,
    ;
}

/// Exact norm preservation of the unnormalized Cayley rotor and Cauchy-Schwarz
/// bound guaranteeing `|num_x| < denom * 2^32` and `|num_y| < denom * 2^32`.
proof fn lemma_cayley_numerator_norm_and_bounds(
    x: int,
    y: int,
    w: int,
    n1: int,
    n2: int,
    denom: int,
    num_x: int,
    num_y: int,
)
    requires
        -2_147_483_648int <= x <= 2_147_483_647int,
        -2_147_483_648int <= y <= 2_147_483_647int,
        -4096int <= w <= 4096int,
        n1 == 16_777_216int - w * w,
        n2 == 8192int * w,
        denom == 16_777_216int + w * w,
        num_x == n1 * x - n2 * y,
        num_y == n2 * x + n1 * y,
    ensures
        num_x * num_x + num_y * num_y == denom * denom * (x * x + y * y),
        spec_abs_int(num_x) < denom * 4_294_967_296int,
        spec_abs_int(num_y) < denom * 4_294_967_296int,
{
    lemma_cayley_ring_identity(w);
    let a: int = n1 * x;
    let b: int = n2 * y;
    let c: int = n2 * x;
    let d: int = n1 * y;
    assert(num_x * num_x == a * a - 2 * (a * b) + b * b) by (nonlinear_arith)
        requires num_x == a - b,
    ;
    assert(num_y * num_y == c * c + 2 * (c * d) + d * d) by (nonlinear_arith)
        requires num_y == c + d,
    ;
    assert(a * b == c * d) by (nonlinear_arith)
        requires a == n1 * x, b == n2 * y, c == n2 * x, d == n1 * y,
    ;
    let nsq: int = n1 * n1 + n2 * n2;
    assert(a * a + c * c == nsq * (x * x)) by (nonlinear_arith)
        requires a == n1 * x, c == n2 * x, nsq == n1 * n1 + n2 * n2,
    ;
    assert(b * b + d * d == nsq * (y * y)) by (nonlinear_arith)
        requires b == n2 * y, d == n1 * y, nsq == n1 * n1 + n2 * n2,
    ;
    let r2: int = x * x + y * y;
    let d2: int = denom * denom;
    assert(nsq == d2);
    assert(nsq * (x * x) + nsq * (y * y) == d2 * r2) by (nonlinear_arith)
        requires nsq == d2, r2 == x * x + y * y,
    ;
    assert(num_x * num_x + num_y * num_y == d2 * r2);

    assert(w * w >= 0) by (nonlinear_arith);
    assert(denom >= 16_777_216int);
    assert(x * x <= 4_611_686_018_427_387_904int) by (nonlinear_arith)
        requires -2_147_483_648int <= x <= 2_147_483_647int,
    ;
    assert(y * y <= 4_611_686_018_427_387_904int) by (nonlinear_arith)
        requires -2_147_483_648int <= y <= 2_147_483_647int,
    ;
    assert(r2 < 18_446_744_073_709_551_616int);
    assert(d2 > 0) by (nonlinear_arith)
        requires denom >= 16_777_216int, d2 == denom * denom,
    ;
    let bound: int = denom * 4_294_967_296int;
    assert(bound * bound == d2 * 18_446_744_073_709_551_616int) by (nonlinear_arith)
        requires bound == denom * 4_294_967_296int, d2 == denom * denom,
    ;
    assert(d2 * r2 < d2 * 18_446_744_073_709_551_616int) by (nonlinear_arith)
        requires d2 > 0, r2 < 18_446_744_073_709_551_616int,
    ;
    assert(num_x * num_x >= 0) by (nonlinear_arith);
    assert(num_y * num_y >= 0) by (nonlinear_arith);
    assert(num_x * num_x < bound * bound);
    assert(num_y * num_y < bound * bound);
    assert(spec_abs_int(num_x) < bound) by (nonlinear_arith)
        requires bound > 0, num_x * num_x < bound * bound,
    ;
    assert(spec_abs_int(num_y) < bound) by (nonlinear_arith)
        requires bound > 0, num_y * num_y < bound * bound,
    ;
}

/// Truncating division shrinks squared norm: `(trunc(a/d) * d)^2 <= a^2`.
proof fn lemma_trunc_div_sq_le(a: int, d: int, q: int)
    requires
        d > 0,
        q == spec_trunc_div(a, d),
    ensures
        (q * d) * (q * d) <= a * a,
{
    if a >= 0 {
        assert(0 <= q * d <= a) by (nonlinear_arith)
            requires
                d > 0,
                a >= 0,
                q == a / d,
        ;
        assert((q * d) * (q * d) <= a * a) by (nonlinear_arith)
            requires
                0 <= q * d <= a,
        ;
    } else {
        let na: int = -a;
        let nq: int = -q;
        assert(0 <= nq * d <= na) by (nonlinear_arith)
            requires
                d > 0,
                na == -a,
                na > 0,
                nq == na / d,
        ;
        assert((q * d) * (q * d) <= a * a) by (nonlinear_arith)
            requires
                na == -a,
                nq == -q,
                0 <= nq * d <= na,
        ;
    }
}

/// Bit-vector overflow freedom for `step()` angular rate shift arithmetic.
proof fn lemma_step_rate_shift_no_overflow(u: i32, bias: i64, sh: u32)
    requires
        0i64 <= bias <= 4096i64,
        sh <= 4u32,
    ensures
        ({
            let s1: i64 = (u as i64) >> 10i64;
            let p_int: int = (s1 as int) * (bias as int);
            let p: i64 = p_int as i64;
            let s2: i64 = p >> 12i64;
            let r: i64 = s2 << sh;
            -2_097_152i64 <= s1 <= 2_097_151i64
                && i64::MIN as int <= p_int <= i64::MAX as int
                && (p as int) == p_int
                && -2_097_152i64 <= s2 <= 2_097_152i64
                && -33_554_432i64 <= r <= 33_554_432i64
        }),
{
    let s1: i64 = (u as i64) >> 10i64;
    assert(-2_097_152i64 <= s1 <= 2_097_151i64) by (bit_vector)
        requires
            s1 == ((u as i64) >> 10i64),
    ;
    assert(-8_589_934_592int <= (s1 as int) * (bias as int) <= 8_589_934_592int)
        by (nonlinear_arith)
        requires
            -2_097_152i64 <= s1 <= 2_097_151i64,
            0i64 <= bias <= 4096i64,
    ;
    let p: i64 = ((s1 as int) * (bias as int)) as i64;
    let s2: i64 = p >> 12i64;
    let r: i64 = s2 << sh;
    assert(-2_097_152i64 <= s2 <= 2_097_152i64 && -33_554_432i64 <= r <= 33_554_432i64)
        by (bit_vector)
        requires
            -8_589_934_592i64 <= p <= 8_589_934_592i64,
            sh <= 4u32,
            s2 == (p >> 12i64),
            r == (s2 << sh),
    ;
}

/// Bit-vector helper for viscous damping shift `nu << shift` (`0 <= nu <= 4096`, `shift <= 5`).
proof fn lemma_viscous_shift_bv(nu: i64, shift: u32)
    requires
        0i64 <= nu <= 4096i64,
        shift <= 5u32,
    ensures
        0i64 <= (nu << shift) <= 131_072i64,
        nu > 0i64 ==> (nu << shift) >= nu,
{
    assert(
        0i64 <= (nu << shift) && (nu << shift) <= 131_072i64
            && (nu > 0i64 ==> (nu << shift) >= nu)
    ) by (bit_vector)
        requires
            0i64 <= nu <= 4096i64,
            shift <= 5u32,
    ;
}

/// Updating one `u_plus` lane shifts `spec_l2_prefix` by `up1[idx]^2 - up0[idx]^2`.
proof fn lemma_l2_prefix_update_plus(
    up0: Seq<i32>,
    up1: Seq<i32>,
    um: Seq<i32>,
    idx: int,
    k: nat,
)
    requires
        up0.len() == 8,
        up1.len() == 8,
        um.len() == 8,
        0 <= idx < 8,
        k <= 8,
        forall|j: int| 0 <= j < 8 && j != idx ==> up1[j] == up0[j],
    ensures
        (idx < k ==> spec_l2_prefix(up1, um, k) - spec_l2_prefix(up0, um, k)
            == (up1[idx] as int) * (up1[idx] as int) - (up0[idx] as int) * (up0[idx] as int)),
        (idx >= k ==> spec_l2_prefix(up1, um, k) == spec_l2_prefix(up0, um, k)),
    decreases k,
{
    if k > 0 {
        lemma_l2_prefix_update_plus(up0, up1, um, idx, (k - 1) as nat);
    }
}

/// Updating one `u_minus` lane shifts `spec_l2_prefix` by `um1[idx]^2 - um0[idx]^2`.
proof fn lemma_l2_prefix_update_minus(
    up: Seq<i32>,
    um0: Seq<i32>,
    um1: Seq<i32>,
    idx: int,
    k: nat,
)
    requires
        up.len() == 8,
        um0.len() == 8,
        um1.len() == 8,
        0 <= idx < 8,
        k <= 8,
        forall|j: int| 0 <= j < 8 && j != idx ==> um1[j] == um0[j],
    ensures
        (idx < k ==> spec_l2_prefix(up, um1, k) - spec_l2_prefix(up, um0, k)
            == (um1[idx] as int) * (um1[idx] as int) - (um0[idx] as int) * (um0[idx] as int)),
        (idx >= k ==> spec_l2_prefix(up, um1, k) == spec_l2_prefix(up, um0, k)),
    decreases k,
{
    if k > 0 {
        lemma_l2_prefix_update_minus(up, um0, um1, idx, (k - 1) as nat);
    }
}

/// Non-negativity of `spec_l2_prefix` and `spec_besov_prefix`.
proof fn lemma_energy_and_besov_nonneg(up: Seq<i32>, um: Seq<i32>, s: nat, k: nat)
    requires
        up.len() == 8,
        um.len() == 8,
        k <= 8,
    ensures
        spec_l2_prefix(up, um, k) >= 0,
        spec_besov_prefix(up, um, s, k) >= 0,
    decreases k,
{
    if k > 0 {
        lemma_energy_and_besov_nonneg(up, um, s, (k - 1) as nat);
        let idx: int = (k - 1) as int;
        assert((up[idx] as int) * (up[idx] as int) >= 0) by (nonlinear_arith);
        assert((um[idx] as int) * (um[idx] as int) >= 0) by (nonlinear_arith);
    }
}

/// Elementwise magnitude contraction implies `L^2` non-increase, `B^0` non-increase,
/// zero preservation, and strict `B^0` decrease when every nonzero lane strictly contracts.
proof fn lemma_elementwise_contraction(
    up0: Seq<i32>,
    um0: Seq<i32>,
    up1: Seq<i32>,
    um1: Seq<i32>,
    strict: bool,
    k: nat,
)
    requires
        up0.len() == 8,
        um0.len() == 8,
        up1.len() == 8,
        um1.len() == 8,
        k <= 8,
        forall|i: int| #![auto] 0 <= i < k ==> (
            spec_abs_int(up1[i] as int) <= spec_abs_int(up0[i] as int)
                && spec_abs_int(um1[i] as int) <= spec_abs_int(um0[i] as int)
        ),
        strict ==> forall|i: int| #![auto] 0 <= i < k ==> (
            (up0[i] != 0 ==> spec_abs_int(up1[i] as int) < spec_abs_int(up0[i] as int))
                && (um0[i] != 0 ==> spec_abs_int(um1[i] as int) < spec_abs_int(um0[i] as int))
        ),
    ensures
        spec_l2_prefix(up1, um1, k) <= spec_l2_prefix(up0, um0, k),
        spec_besov_prefix(up1, um1, 0, k) <= spec_besov_prefix(up0, um0, 0, k),
        spec_besov_prefix(up0, um0, 0, k) == 0 ==> spec_besov_prefix(up1, um1, 0, k) == 0,
        (strict && spec_besov_prefix(up0, um0, 0, k) > 0)
            ==> spec_besov_prefix(up1, um1, 0, k) < spec_besov_prefix(up0, um0, 0, k),
    decreases k,
{
    if k > 0 {
        let prev: nat = (k - 1) as nat;
        let idx: int = prev as int;
        lemma_elementwise_contraction(up0, um0, up1, um1, strict, prev);
        lemma_energy_and_besov_nonneg(up0, um0, 0, prev);
        lemma_energy_and_besov_nonneg(up1, um1, 0, prev);
        assert((up1[idx] as int) * (up1[idx] as int) <= (up0[idx] as int) * (up0[idx] as int))
            by (nonlinear_arith)
            requires
                spec_abs_int(up1[idx] as int) <= spec_abs_int(up0[idx] as int),
        ;
        assert((um1[idx] as int) * (um1[idx] as int) <= (um0[idx] as int) * (um0[idx] as int))
            by (nonlinear_arith)
            requires
                spec_abs_int(um1[idx] as int) <= spec_abs_int(um0[idx] as int),
        ;
        assert(spec_pow2(0 * (idx as nat)) == 1);
        assert(spec_shell_l1(up0, um0, idx) * (spec_pow2(0 * (idx as nat)) as int)
            == spec_shell_l1(up0, um0, idx)) by (nonlinear_arith)
            requires
                spec_pow2(0 * (idx as nat)) == 1,
        ;
        assert(spec_shell_l1(up1, um1, idx) * (spec_pow2(0 * (idx as nat)) as int)
            == spec_shell_l1(up1, um1, idx)) by (nonlinear_arith)
            requires
                spec_pow2(0 * (idx as nat)) == 1,
        ;
    }
}

// ===========================================================================
// 3. Verified Executable Helpers & ChiralDyadicCell64 Kernel
// ===========================================================================

/// Functional single-lane update for `[i32; 8]` preserving all other 7 lanes.
pub fn set_lane8(arr: [i32; 8], idx: usize, val: i32) -> (out: [i32; 8])
    requires
        idx < 8,
    ensures
        out@[idx as int] == val,
        forall|k: int| 0 <= k < 8 && k != (idx as int) ==> out@[k] == arr@[k],
{
    [
        if idx == 0 { val } else { arr[0] },
        if idx == 1 { val } else { arr[1] },
        if idx == 2 { val } else { arr[2] },
        if idx == 3 { val } else { arr[3] },
        if idx == 4 { val } else { arr[4] },
        if idx == 5 { val } else { arr[5] },
        if idx == 6 { val } else { arr[6] },
        if idx == 7 { val } else { arr[7] },
    ]
}

/// Verified saturating `u64` addition.
pub fn sat_add_u64(a: u64, b: u64) -> (res: u64)
    ensures
        (res as int) == if (a as int) + (b as int) > (u64::MAX as int) {
            u64::MAX as int
        } else {
            (a as int) + (b as int)
        },
{
    if a > u64::MAX - b {
        u64::MAX
    } else {
        a + b
    }
}

/// Verified saturating `u64` subtraction.
pub fn sat_sub_u64(a: u64, b: u64) -> (res: u64)
    ensures
        (res as int) == if a >= b { (a as int) - (b as int) } else { 0 },
{
    if a >= b {
        a - b
    } else {
        0
    }
}

/// Verified saturating `u64` multiplication.
pub fn sat_mul_u64(a: u64, b: u64) -> (res: u64)
    ensures
        (res as int) == if (a as int) * (b as int) > (u64::MAX as int) {
            u64::MAX as int
        } else {
            (a as int) * (b as int)
        },
{
    if a == 0 || b == 0 {
        0
    } else if a > u64::MAX / b {
        proof {
            assert((a as int) * (b as int) > (u64::MAX as int)) by (nonlinear_arith)
                requires
                    b > 0,
                    a > u64::MAX / b,
            ;
        }
        u64::MAX
    } else {
        proof {
            assert((a as int) * (b as int) <= (u64::MAX as int)) by (nonlinear_arith)
                requires
                    b > 0,
                    a <= u64::MAX / b,
            ;
        }
        a * b
    }
}

/// 64-byte cache-line-aligned 8-shell Littlewood-Paley chiral dyadic state cell.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChiralDyadicCell64 {
    /// Homochiral / coherent upscale lane (Q16.16)
    pub u_plus: [i32; 8],
    /// Heterochiral / high-k churn lane (Q16.16)
    pub u_minus: [i32; 8],
}

impl ChiralDyadicCell64 {
    /// Construct the zero state cell.
    pub fn zero() -> (c: Self)
        ensures
            spec_besov_norm(c, 0) == 0,
            spec_l2_energy(c) == 0,
            forall|k: int| 0 <= k < 8 ==> (c.u_plus@[k] == 0i32 && c.u_minus@[k] == 0i32),
    {
        let c = ChiralDyadicCell64 {
            u_plus: [0i32; 8],
            u_minus: [0i32; 8],
        };
        proof {
            assert(spec_besov_prefix(c.u_plus@, c.u_minus@, 0, 8) == 0) by {
                reveal_with_fuel(spec_besov_prefix, 9);
            };
            assert(spec_l2_prefix(c.u_plus@, c.u_minus@, 8) == 0) by {
                reveal_with_fuel(spec_l2_prefix, 9);
            };
        }
        c
    }

    /// Branchless constant-time `|x|` widened to `u64` across all `x: i32`.
    pub fn ct_abs_u64(x: i32) -> (res: u64)
        ensures
            (res as int) == spec_abs_int(x as int),
            res <= 2_147_483_648u64,
            (res == 0u64) <==> (x == 0i32),
    {
        let v: i64 = x as i64;
        let m: i64 = v >> 63i64;
        proof {
            lemma_ct_abs_i32_bv(x);
        }
        ((v ^ m) - m) as u64
    }

    /// Clamp `v` to `[lo, hi]`, preserving magnitude contraction whenever `0 in [lo, hi]`.
    pub fn ct_clamp_i64(v: i64, lo: i64, hi: i64) -> (res: i64)
        requires
            lo <= hi,
        ensures
            (res as int) == spec_clamp_int(v as int, lo as int, hi as int),
            lo <= res <= hi,
            (lo <= 0i64 && 0i64 <= hi) ==> spec_abs_int(res as int) <= spec_abs_int(v as int),
    {
        if v < lo {
            lo
        } else if v > hi {
            hi
        } else {
            v
        }
    }

    /// Branchless truncating-toward-zero division `prod / 4096` across ALL `prod: i64`.
    pub fn ct_div_pow2_12(prod: i64) -> (res: i64)
        ensures
            (res as int) == spec_trunc_div(prod as int, 4096int),
            prod >= 0i64 ==> (0i64 <= res && (res as int) * 4096int <= (prod as int)),
            prod <= 0i64 ==> (res <= 0i64 && (prod as int) <= (res as int) * 4096int),
    {
        let bias: i64 = (prod >> 63i64) & 4095i64;
        proof {
            lemma_ct_div_pow2_12_bv(prod);
        }
        let sum: i64 = prod + bias;
        let q: i64 = sum >> 12i64;
        proof {
            assert(sum == prod.wrapping_add(bias));
            lemma_trunc_div_unique(prod as int, 4096int, q as int);
        }
        q
    }

    /// Hardware-constant-time signed truncating division `num / denom` via fixed
    /// 32-iteration branchless shift-subtract (zero `idiv`, zero data-dependent branches).
    ///
    /// Verified for all `denom in [16_777_216, 33_554_432]` and `|num| < denom * 2^32`.
    pub fn ct_sdiv_q32(num: i64, denom: i64) -> (res: i64)
        requires
            16_777_216i64 <= denom <= 33_554_432i64,
            spec_abs_int(num as int) < (denom as int) * 4_294_967_296int,
        ensures
            (res as int) == spec_trunc_div(num as int, denom as int),
            spec_abs_int(res as int) < 4_294_967_296int,
    {
        proof {
            assert(num > i64::MIN);
            lemma_ct_abs_i64_bv(num);
            lemma_pow2_bounds(32);
        }
        let sign: i64 = num >> 63i64;
        let abs_num: u64 = ((num ^ sign) - sign) as u64;
        let d: u64 = denom as u64;

        let mut rem: u64 = abs_num;
        let mut q: u64 = 0u64;
        let mut step: u32 = 0u32;

        proof {
            assert((0u64 & (1u64 << 32u32).wrapping_sub(1u64)) == 0u64) by (bit_vector);
        }

        while step < 32u32
            invariant
                0u32 <= step <= 32u32,
                16_777_216u64 <= d <= 33_554_432u64,
                (abs_num as int) == spec_abs_int(num as int),
                q < 4_294_967_296u64,
                (q & (1u64 << ((32u32 - step) as u32)).wrapping_sub(1u64)) == 0u64,
                (abs_num as int) == (q as int) * (d as int) + (rem as int),
                (rem as int) < (d as int) * (spec_pow2((32u32 - step) as nat) as int),
            decreases 32u32 - step,
        {
            let bit: u32 = 31u32 - step;
            proof {
                lemma_pow2_bounds((32u32 - step) as nat);
                lemma_pow2_bounds(bit as nat);
                assert(spec_pow2((32u32 - step) as nat) == 2 * spec_pow2(bit as nat));
                assert((d as int) * (spec_pow2(bit as nat) as int)
                    < 9_223_372_036_854_775_808int) by (nonlinear_arith)
                    requires
                        d <= 33_554_432u64,
                        spec_pow2(bit as nat) <= 4_294_967_296nat,
                ;
                assert((rem as int) < 9_223_372_036_854_775_808int) by (nonlinear_arith)
                    requires
                        (rem as int) < (d as int) * (spec_pow2((32u32 - step) as nat) as int),
                        d <= 33_554_432u64,
                        spec_pow2((32u32 - step) as nat) <= 4_294_967_296nat,
                ;
                lemma_u64_shl_eq_mul(d, bit);
                lemma_u64_shl_eq_mul(1u64, bit);
            }
            let shifted_d: u64 = d << bit;
            proof {
                assert(((bit + 1u32) as u32) == ((32u32 - step) as u32));
                lemma_ct_sdiv_step_bv(rem, shifted_d, q, bit);
            }
            let borrow: u64 = (rem.wrapping_sub(shifted_d)) >> 63u64;
            let keep: u64 = 1u64 - borrow;
            proof {
                assert(keep == 1u64.wrapping_sub(borrow));
            }
            let mask: u64 = 0u64.wrapping_sub(keep);
            let old_rem: Ghost<u64> = Ghost(rem);
            let old_q: Ghost<u64> = Ghost(q);
            rem = rem.wrapping_sub(shifted_d & mask);
            q = q | (keep << bit);
            proof {
                if old_rem@ >= shifted_d {
                    assert(rem == old_rem@ - shifted_d);
                    assert(q == old_q@ + (1u64 << bit));
                    assert((q as int) * (d as int) + (rem as int)
                        == (old_q@ as int) * (d as int) + (old_rem@ as int))
                        by (nonlinear_arith)
                        requires
                            (q as int) == (old_q@ as int) + (spec_pow2(bit as nat) as int),
                            (shifted_d as int) == (d as int) * (spec_pow2(bit as nat) as int),
                            (rem as int) == (old_rem@ as int) - (shifted_d as int),
                    ;
                    assert((rem as int) < (d as int) * (spec_pow2(bit as nat) as int))
                        by (nonlinear_arith)
                        requires
                            (old_rem@ as int) < (d as int) * (2 * (spec_pow2(bit as nat) as int)),
                            (shifted_d as int) == (d as int) * (spec_pow2(bit as nat) as int),
                            (rem as int) == (old_rem@ as int) - (shifted_d as int),
                    ;
                } else {
                    assert(rem == old_rem@);
                    assert(q == old_q@);
                }
            }
            step = step + 1u32;
        }

        proof {
            assert(spec_pow2(0) == 1);
            assert((d as int) * (spec_pow2(0) as int) == (d as int)) by (nonlinear_arith)
                requires
                    spec_pow2(0) == 1,
            ;
            assert((rem as int) < (d as int));
            assert((abs_num as int) == (q as int) * (d as int) + (rem as int));
        }

        let qi: i64 = q as i64;
        proof {
            lemma_ct_apply_sign_bv(qi, sign);
        }
        let res: i64 = (qi ^ sign) - sign;
        proof {
            if num >= 0i64 {
                assert((res as int) == (q as int));
                assert(0 <= (num as int) - (res as int) * (denom as int)
                    && (num as int) - (res as int) * (denom as int) < (denom as int));
            } else {
                assert((res as int) == -(q as int));
                assert(-(denom as int) < (num as int) - (res as int) * (denom as int)
                    && (num as int) - (res as int) * (denom as int) <= 0) by (nonlinear_arith)
                    requires
                        (res as int) == -(q as int),
                        -(num as int) == (q as int) * (denom as int) + (rem as int),
                        0 <= (rem as int) < (denom as int),
                ;
            }
            lemma_trunc_div_unique(num as int, denom as int, res as int);
        }
        res
    }

    /// Discrete Besov `B^s_{infty,1}` peak norm (`s_shift` clamped to `0..=2`).
    pub fn besov_peak_norm(&self, s_shift: u32) -> (acc: u64)
        ensures
            (acc as int) == spec_besov_norm(*self, s_shift),
            acc <= 562_949_953_421_312u64,
    {
        let s: u32 = if s_shift > 2u32 { 2u32 } else { s_shift };
        let mut acc: u64 = 0u64;
        let mut n: usize = 0usize;
        while n < 8usize
            invariant
                0usize <= n <= 8usize,
                s <= 2u32,
                (s as nat) == (if s_shift > 2 { 2nat } else { s_shift as nat }),
                (acc as int) == spec_besov_prefix(self.u_plus@, self.u_minus@, s as nat, n as nat),
                (acc as int) <= (n as int) * 70_368_744_177_664int,
            decreases 8usize - n,
        {
            let a_p: u64 = Self::ct_abs_u64(self.u_plus[n]);
            let a_m: u64 = Self::ct_abs_u64(self.u_minus[n]);
            let shell_l1: u64 = a_p + a_m;
            proof {
                assert((s as int) * (n as int) <= 14int) by (nonlinear_arith)
                    requires
                        s <= 2u32,
                        n < 8usize,
                ;
            }
            let shift: u32 = s * (n as u32);
            proof {
                assert(shift <= 14u32);
                lemma_pow2_bounds(shift as nat);
                assert((shell_l1 as int) * (spec_pow2(shift as nat) as int)
                    <= 70_368_744_177_664int) by (nonlinear_arith)
                    requires
                        shell_l1 <= 4_294_967_296u64,
                        spec_pow2(shift as nat) <= 16_384nat,
                ;
                lemma_u64_shl_eq_mul(shell_l1, shift);
            }
            let weighted: u64 = shell_l1 << shift;
            acc = sat_add_u64(acc, weighted);
            proof {
                assert((acc as int)
                    == spec_besov_prefix(self.u_plus@, self.u_minus@, s as nat, (n + 1) as nat));
            }
            n = n + 1usize;
        }
        acc
    }

    /// Overflow-free, `idiv`-free constant-time rational Cayley `SO(2)` rotor
    /// across ALL `(x, y, w_q12): (i32, i32, i32)`.
    ///
    /// Guarantees exact ring identity and unbounded `L^2` energy non-increase:
    /// `(nx as int)^2 + (ny as int)^2 <= (x as int)^2 + (y as int)^2`.
    pub fn cayley_so2_q12(x: i32, y: i32, w_q12: i32) -> (res: (i32, i32))
        ensures
            ({
                let (nx, ny) = res;
                let w: int = spec_clamp_int(w_q12 as int, -4096int, 4096int);
                let s2: int = 16_777_216int;
                let ww: int = w * w;
                (s2 - ww) * (s2 - ww) + (8192int * w) * (8192int * w) == (s2 + ww) * (s2 + ww)
                    && (nx as int) * (nx as int) + (ny as int) * (ny as int)
                        <= (x as int) * (x as int) + (y as int) * (y as int)
            }),
    {
        let w: i64 = Self::ct_clamp_i64(w_q12 as i64, -4096i64, 4096i64);
        let s2: i64 = 16_777_216i64;
        proof {
            assert(0int <= (w as int) * (w as int) <= 16_777_216int) by (nonlinear_arith)
                requires
                    -4096i64 <= w <= 4096i64,
            ;
        }
        let ww: i64 = w * w;
        let denom: i64 = s2 + ww;
        let n1: i64 = s2 - ww;
        let n2: i64 = 8192i64 * w;

        let xi: i64 = x as i64;
        let yi: i64 = y as i64;
        proof {
            assert(-36_028_797_018_963_968int <= (n1 as int) * (xi as int) <= 36_028_797_018_963_968int)
                by (nonlinear_arith)
                requires 0i64 <= n1 <= 16_777_216i64, -2_147_483_648i64 <= xi <= 2_147_483_647i64,
            ;
            assert(-36_028_797_018_963_968int <= (n1 as int) * (yi as int) <= 36_028_797_018_963_968int)
                by (nonlinear_arith)
                requires 0i64 <= n1 <= 16_777_216i64, -2_147_483_648i64 <= yi <= 2_147_483_647i64,
            ;
            assert(-72_057_594_037_927_936int <= (n2 as int) * (xi as int) <= 72_057_594_037_927_936int)
                by (nonlinear_arith)
                requires -33_554_432i64 <= n2 <= 33_554_432i64, -2_147_483_648i64 <= xi <= 2_147_483_647i64,
            ;
            assert(-72_057_594_037_927_936int <= (n2 as int) * (yi as int) <= 72_057_594_037_927_936int)
                by (nonlinear_arith)
                requires -33_554_432i64 <= n2 <= 33_554_432i64, -2_147_483_648i64 <= yi <= 2_147_483_647i64,
            ;
        }
        let num_x: i64 = n1 * xi - n2 * yi;
        let num_y: i64 = n2 * xi + n1 * yi;

        proof {
            lemma_cayley_numerator_norm_and_bounds(
                x as int,
                y as int,
                w as int,
                n1 as int,
                n2 as int,
                denom as int,
                num_x as int,
                num_y as int,
            );
        }

        let qx: i64 = Self::ct_sdiv_q32(num_x, denom);
        let qy: i64 = Self::ct_sdiv_q32(num_y, denom);
        let cx: i32 = Self::ct_clamp_i64(qx, i32::MIN as i64, i32::MAX as i64) as i32;
        let cy: i32 = Self::ct_clamp_i64(qy, i32::MIN as i64, i32::MAX as i64) as i32;

        proof {
            lemma_cayley_ring_identity(w as int);
            lemma_trunc_div_sq_le(num_x as int, denom as int, qx as int);
            lemma_trunc_div_sq_le(num_y as int, denom as int, qy as int);
            let d2: int = (denom as int) * (denom as int);
            let qx2: int = (qx as int) * (qx as int);
            let qy2: int = (qy as int) * (qy as int);
            let q2: int = qx2 + qy2;
            let r2: int = (x as int) * (x as int) + (y as int) * (y as int);
            assert(((qx as int) * (denom as int)) * ((qx as int) * (denom as int)) == qx2 * d2)
                by (nonlinear_arith)
                requires qx2 == (qx as int) * (qx as int), d2 == (denom as int) * (denom as int),
            ;
            assert(((qy as int) * (denom as int)) * ((qy as int) * (denom as int)) == qy2 * d2)
                by (nonlinear_arith)
                requires qy2 == (qy as int) * (qy as int), d2 == (denom as int) * (denom as int),
            ;
            assert(qx2 * d2 + qy2 * d2 == q2 * d2) by (nonlinear_arith)
                requires q2 == qx2 + qy2,
            ;
            assert(d2 > 0) by (nonlinear_arith)
                requires denom >= 16_777_216i64, d2 == (denom as int) * (denom as int),
            ;
            assert(q2 * d2 <= d2 * r2);
            assert(q2 <= r2) by (nonlinear_arith)
                requires d2 > 0, q2 * d2 <= d2 * r2,
            ;
            assert((cx as int) * (cx as int) <= qx2) by (nonlinear_arith)
                requires spec_abs_int(cx as int) <= spec_abs_int(qx as int), qx2 == (qx as int) * (qx as int),
            ;
            assert((cy as int) * (cy as int) <= qy2) by (nonlinear_arith)
                requires spec_abs_int(cy as int) <= spec_abs_int(qy as int), qy2 == (qy as int) * (qy as int),
            ;
        }
        (cx, cy)
    }

    /// Pure scale-dependent viscous damping stage using truncating `/ 4096` arithmetic.
    ///
    /// Strictly decreases `besov_peak_norm(0)` whenever `nu_q12 > 0` and the cell is
    /// nonzero, preserves zero at zero, and never increases `L^2` energy.
    pub fn viscous_damp(&mut self, nu_q12: u16)
        ensures
            spec_l2_energy(*final(self)) <= spec_l2_energy(*old(self)),
            spec_besov_norm(*final(self), 0) <= spec_besov_norm(*old(self), 0),
            spec_besov_norm(*old(self), 0) == 0 ==> spec_besov_norm(*final(self), 0) == 0,
            (nu_q12 > 0u16 && spec_besov_norm(*old(self), 0) > 0)
                ==> spec_besov_norm(*final(self), 0) < spec_besov_norm(*old(self), 0),
            forall|k: int| #![auto] 0 <= k < 8 ==> (
                spec_abs_int(final(self).u_plus@[k] as int)
                    <= spec_abs_int(old(self).u_plus@[k] as int)
                && spec_abs_int(final(self).u_minus@[k] as int)
                    <= spec_abs_int(old(self).u_minus@[k] as int)
            ),
    {
        let init_up: Ghost<Seq<i32>> = Ghost(self.u_plus@);
        let init_um: Ghost<Seq<i32>> = Ghost(self.u_minus@);
        let nu: i64 = Self::ct_clamp_i64(nu_q12 as i64, 0i64, 4096i64);
        let mut j: usize = 0usize;

        while j < 8usize
            invariant
                0usize <= j <= 8usize,
                0i64 <= nu <= 4096i64,
                (nu > 0i64) <==> (nu_q12 > 0u16),
                init_up@ == old(self).u_plus@,
                init_um@ == old(self).u_minus@,
                forall|k: int| #![auto] (j as int) <= k < 8 ==> (
                    self.u_plus@[k] == init_up@[k] && self.u_minus@[k] == init_um@[k]
                ),
                forall|k: int| #![auto] 0 <= k < (j as int) ==> (
                    spec_abs_int(self.u_plus@[k] as int) <= spec_abs_int(init_up@[k] as int)
                    && spec_abs_int(self.u_minus@[k] as int) <= spec_abs_int(init_um@[k] as int)
                ),
                nu_q12 > 0u16 ==> forall|k: int| #![auto] 0 <= k < (j as int) ==> (
                    (init_up@[k] != 0i32
                        ==> spec_abs_int(self.u_plus@[k] as int) < spec_abs_int(init_up@[k] as int))
                    && (init_um@[k] != 0i32
                        ==> spec_abs_int(self.u_minus@[k] as int) < spec_abs_int(init_um@[k] as int))
                ),
            decreases 8usize - j,
        {
            let shift: u32 = if j < 5usize { j as u32 } else { 5u32 };
            proof {
                lemma_viscous_shift_bv(nu, shift);
            }
            let damp_q12: i64 = Self::ct_clamp_i64(nu << shift, 0i64, 4096i64);
            let keep_q12: i64 = 4096i64 - damp_q12;

            let up_val: i32 = self.u_plus[j];
            let um_val: i32 = self.u_minus[j];

            proof {
                assert(
                    -8_796_093_022_208int <= (up_val as int) * (keep_q12 as int) <= 8_796_093_022_208int
                    && -8_796_093_022_208int <= (um_val as int) * (keep_q12 as int) <= 8_796_093_022_208int
                ) by (nonlinear_arith)
                    requires
                        -2_147_483_648i32 <= up_val <= 2_147_483_647i32,
                        -2_147_483_648i32 <= um_val <= 2_147_483_647i32,
                        0i64 <= keep_q12 <= 4096i64,
                ;
            }
            let qp: i64 = Self::ct_div_pow2_12((up_val as i64) * keep_q12);
            let qm: i64 = Self::ct_div_pow2_12((um_val as i64) * keep_q12);

            proof {
                assert(
                    (up_val >= 0i32 ==> (0i64 <= qp && qp <= (up_val as i64)))
                    && (up_val <= 0i32 ==> ((up_val as i64) <= qp && qp <= 0i64))
                    && ((keep_q12 < 4096i64 && up_val != 0i32)
                        ==> spec_abs_int(qp as int) < spec_abs_int(up_val as int))
                ) by (nonlinear_arith)
                    requires
                        0i64 <= keep_q12 <= 4096i64,
                        (qp as int) == spec_trunc_div((up_val as int) * (keep_q12 as int), 4096int),
                ;
                assert(
                    (um_val >= 0i32 ==> (0i64 <= qm && qm <= (um_val as i64)))
                    && (um_val <= 0i32 ==> ((um_val as i64) <= qm && qm <= 0i64))
                    && ((keep_q12 < 4096i64 && um_val != 0i32)
                        ==> spec_abs_int(qm as int) < spec_abs_int(um_val as int))
                ) by (nonlinear_arith)
                    requires
                        0i64 <= keep_q12 <= 4096i64,
                        (qm as int) == spec_trunc_div((um_val as int) * (keep_q12 as int), 4096int),
                ;
            }

            let np: i32 = qp as i32;
            let nm: i32 = qm as i32;
            self.u_plus = set_lane8(self.u_plus, j, np);
            self.u_minus = set_lane8(self.u_minus, j, nm);
            j = j + 1usize;
        }

        proof {
            lemma_elementwise_contraction(
                init_up@,
                init_um@,
                self.u_plus@,
                self.u_minus@,
                nu_q12 > 0u16,
                8,
            );
        }
    }

    /// One chiral dyadic cascade + Besov `B^0_{infty,1}` Banach surge-damping step.
    ///
    /// Monotonically preserves `L^2` energy non-increase across all 8 chiral shells
    /// for all inputs `(nu_base_q12, besov_cap, pitch_q12)`.
    pub fn step(&mut self, nu_base_q12: u16, besov_cap: u64, pitch_q12: u16)
        ensures
            spec_l2_energy(*final(self)) <= spec_l2_energy(*old(self)),
            spec_l2_energy(*old(self)) == 0 ==> spec_l2_energy(*final(self)) == 0,
    {
        let init_energy: Ghost<int> = Ghost(spec_l2_energy(*self));
        let pitch: i64 = Self::ct_clamp_i64(pitch_q12 as i64, 0i64, 4096i64);
        let fwd_bias: i64 = 4096i64 - pitch;

        // 1. Heterochiral forward cascade pairs: (u_plus[n], u_minus[n + 1]) driven by u_minus[n]
        let mut n: usize = 0usize;
        while n < 7usize
            invariant
                0usize <= n <= 7usize,
                0i64 <= fwd_bias <= 4096i64,
                0i64 <= pitch <= 4096i64,
                spec_l2_energy(*self) <= init_energy@,
            decreases 7usize - n,
        {
            let sh: u32 = if n < 4usize { n as u32 } else { 4u32 };
            let drive: i32 = self.u_minus[n];
            proof {
                lemma_step_rate_shift_no_overflow(drive, fwd_bias, sh);
            }
            let raw_rate: i64 = ((((drive as i64) >> 10i64) * fwd_bias) >> 12i64) << sh;
            let rate: i32 = Self::ct_clamp_i64(raw_rate, -4096i64, 4096i64) as i32;

            let old_up_val: i32 = self.u_plus[n];
            let old_um_val: i32 = self.u_minus[n + 1usize];
            let (up, um_next) = Self::cayley_so2_q12(old_up_val, old_um_val, rate);

            let prev_up: Ghost<Seq<i32>> = Ghost(self.u_plus@);
            let prev_um: Ghost<Seq<i32>> = Ghost(self.u_minus@);
            self.u_plus = set_lane8(self.u_plus, n, up);
            let mid_up: Ghost<Seq<i32>> = Ghost(self.u_plus@);
            self.u_minus = set_lane8(self.u_minus, n + 1usize, um_next);

            proof {
                lemma_l2_prefix_update_plus(prev_up@, mid_up@, prev_um@, n as int, 8);
                lemma_l2_prefix_update_minus(mid_up@, prev_um@, self.u_minus@, (n + 1) as int, 8);
            }
            n = n + 1usize;
        }

        // 2. Homochiral inverse cascade pairs: (u_plus[idx], u_plus[idx + 1]) driven by u_plus[idx + 1]
        let mut k: usize = 7usize;
        while k > 0usize
            invariant
                0usize <= k <= 7usize,
                0i64 <= pitch <= 4096i64,
                spec_l2_energy(*self) <= init_energy@,
            decreases k,
        {
            let idx: usize = k - 1usize;
            let sh: u32 = if idx < 4usize { idx as u32 } else { 4u32 };
            let drive: i32 = self.u_plus[idx + 1usize];
            proof {
                lemma_step_rate_shift_no_overflow(drive, pitch, sh);
            }
            let pos_rate: i64 = ((((drive as i64) >> 10i64) * pitch) >> 12i64) << sh;
            let raw_rate: i64 = -pos_rate;
            let rate: i32 = Self::ct_clamp_i64(raw_rate, -4096i64, 4096i64) as i32;

            let old_lo: i32 = self.u_plus[idx];
            let old_hi: i32 = self.u_plus[idx + 1usize];
            let (up_lo, up_hi) = Self::cayley_so2_q12(old_lo, old_hi, rate);

            let prev_up: Ghost<Seq<i32>> = Ghost(self.u_plus@);
            self.u_plus = set_lane8(self.u_plus, idx, up_lo);
            let mid_up: Ghost<Seq<i32>> = Ghost(self.u_plus@);
            self.u_plus = set_lane8(self.u_plus, idx + 1usize, up_hi);

            proof {
                lemma_l2_prefix_update_plus(prev_up@, mid_up@, self.u_minus@, idx as int, 8);
                lemma_l2_prefix_update_plus(
                    mid_up@,
                    self.u_plus@,
                    self.u_minus@,
                    (idx + 1) as int,
                    8,
                );
            }
            k = k - 1usize;
        }

        // 3. Besov B^0_{infty,1} surge viscosity (activates smoothly above besov_cap)
        let peak: u64 = self.besov_peak_norm(0u32);
        let excess: u64 = sat_sub_u64(peak, besov_cap) >> 14u64;
        let surge_sq: u64 = sat_mul_u64(excess, excess);
        let surge: u64 = if surge_sq > 4096u64 { 4096u64 } else { surge_sq };
        let nu_total: u64 = sat_add_u64(nu_base_q12 as u64, surge);
        let nu_q12: u16 = (if nu_total > 4096u64 { 4096u64 } else { nu_total }) as u16;
        self.viscous_damp(nu_q12);

        proof {
            lemma_energy_and_besov_nonneg(self.u_plus@, self.u_minus@, 0, 8);
        }
    }
}

// ===========================================================================
// 4. 4-Regular Helical Torus Topology (`C_N(1, q)` Circulant Neighbors)
// ===========================================================================

/// Euclidean division preserves common divisors (`d | a && d | b <==> d | b && d | (a % b)`).
proof fn lemma_gcd_mod_step(a: int, b: int, d: int)
    requires
        a >= 0,
        b > 0,
        d > 0,
    ensures
        (spec_divides(d, a) && spec_divides(d, b))
            <==> (spec_divides(d, b) && spec_divides(d, a % b)),
{
    let q: int = a / b;
    let r: int = a % b;
    assert(a == q * b + r) by (nonlinear_arith)
        requires
            a >= 0,
            b > 0,
            q == a / b,
            r == a % b,
    ;
    if spec_divides(d, a) && spec_divides(d, b) {
        let ka: int = choose|k: int| spec_mul(k, d) == a;
        let kb: int = choose|k: int| spec_mul(k, d) == b;
        let m: int = ka - q * kb;
        assert(r == m * d) by (nonlinear_arith)
            requires
                a == q * b + r,
                a == ka * d,
                b == kb * d,
                m == ka - q * kb,
        ;
        assert(spec_mul(m, d) == r);
        assert(spec_divides(d, r));
    }
    if spec_divides(d, b) && spec_divides(d, r) {
        let kb: int = choose|k: int| spec_mul(k, d) == b;
        let kr: int = choose|k: int| spec_mul(k, d) == r;
        let m: int = q * kb + kr;
        assert(a == m * d) by (nonlinear_arith)
            requires
                a == q * b + r,
                b == kb * d,
                r == kr * d,
                m == q * kb + kr,
        ;
        assert(spec_mul(m, d) == a);
        assert(spec_divides(d, a));
    }
}

/// Verified Euclidean `gcd(a, b)` for `a > 0 || b > 0`.
pub fn gcd_usize(a: usize, b: usize) -> (g: usize)
    requires
        a > 0 || b > 0,
    ensures
        g > 0,
        spec_divides(g as int, a as int),
        spec_divides(g as int, b as int),
        forall|d: int| spec_divides(d, a as int) && spec_divides(d, b as int)
            ==> spec_divides(d, g as int),
{
    let mut x: usize = a;
    let mut y: usize = b;
    while y != 0usize
        invariant
            x > 0 || y > 0,
            forall|d: int| (spec_divides(d, x as int) && spec_divides(d, y as int))
                <==> (spec_divides(d, a as int) && spec_divides(d, b as int)),
        decreases y,
    {
        let r: usize = x % y;
        proof {
            assert forall|d: int|
                (spec_divides(d, y as int) && spec_divides(d, r as int))
                    <==> (spec_divides(d, a as int) && spec_divides(d, b as int))
            by {
                if d > 0 {
                    lemma_gcd_mod_step(x as int, y as int, d);
                }
            };
        }
        x = y;
        y = r;
    }
    proof {
        assert(spec_mul(1int, x as int) == (x as int));
        assert(spec_divides(x as int, x as int));
        assert(spec_mul(0int, x as int) == 0int);
        assert(spec_divides(x as int, 0int));
    }
    x
}

/// Overflow-free modular addition `(idx + step) % n` for `idx < n` and `0 < step < n`.
pub fn mod_add_usize(idx: usize, step: usize, n: usize) -> (res: usize)
    requires
        idx < n,
        0 < step < n,
    ensures
        res < n,
        (res as int) == if (idx as int) + (step as int) < (n as int) {
            (idx as int) + (step as int)
        } else {
            (idx as int) + (step as int) - (n as int)
        },
        (res as int) == ((idx as int) + (step as int)) % (n as int),
{
    let rem: usize = n - step;
    if idx < rem {
        let out: usize = idx + step;
        proof {
            assert((out as int) == ((idx as int) + (step as int)) % (n as int))
                by (nonlinear_arith)
                requires
                    0 <= idx,
                    0 < step < n,
                    out == idx + step,
                    out < n,
            ;
        }
        out
    } else {
        let out: usize = idx - rem;
        proof {
            assert((out as int) == ((idx as int) + (step as int)) % (n as int))
                by (nonlinear_arith)
                requires
                    0 <= idx < n,
                    0 < step < n,
                    rem == n - step,
                    idx >= rem,
                    out == idx - rem,
            ;
        }
        out
    }
}

/// Overflow-free modular subtraction `(idx + n - step) % n` for `idx < n` and `0 < step < n`.
pub fn mod_sub_usize(idx: usize, step: usize, n: usize) -> (res: usize)
    requires
        idx < n,
        0 < step < n,
    ensures
        res < n,
        (res as int) == if idx >= step {
            (idx as int) - (step as int)
        } else {
            (idx as int) + (n as int) - (step as int)
        },
        (res as int) == ((idx as int) + (n as int) - (step as int)) % (n as int),
{
    if idx >= step {
        let out: usize = idx - step;
        proof {
            assert((out as int) == ((idx as int) + (n as int) - (step as int)) % (n as int))
                by (nonlinear_arith)
                requires
                    0 <= idx < n,
                    0 < step < n,
                    idx >= step,
                    out == idx - step,
            ;
        }
        out
    } else {
        let out: usize = idx + (n - step);
        proof {
            assert((out as int) == ((idx as int) + (n as int) - (step as int)) % (n as int))
                by (nonlinear_arith)
                requires
                    0 <= idx < n,
                    0 < step < n,
                    idx < step,
                    out == idx + (n - step),
            ;
        }
        out
    }
}

/// Compute the 4-regular twisted-torus circulant `C_N(1, q)` neighbors
/// `[idx + 1, idx - 1, idx + q, idx - q] mod n_peers` with zero overflow.
///
/// Proves all 4 neighbors are in-bounds, `!= idx`, and pairwise strictly distinct
/// for all `n_peers >= 5`, `2 <= q <= n_peers - 2`, `2 * q != n_peers`, `idx < n_peers`.
pub fn helical_torus_neighbors(n_peers: usize, q: usize, idx: usize) -> (neighbors: [usize; 4])
    requires
        n_peers >= 5,
        2 <= q <= n_peers - 2,
        2 * (q as int) != (n_peers as int),
        idx < n_peers,
    ensures
        (neighbors@[0] as int) == ((idx as int) + 1) % (n_peers as int),
        (neighbors@[1] as int) == ((idx as int) + (n_peers as int) - 1) % (n_peers as int),
        (neighbors@[2] as int) == ((idx as int) + (q as int)) % (n_peers as int),
        (neighbors@[3] as int) == ((idx as int) + (n_peers as int) - (q as int)) % (n_peers as int),
        forall|i: int| 0 <= i < 4 ==> (neighbors@[i] < n_peers && neighbors@[i] != idx),
        forall|i: int, j: int| 0 <= i < 4 && 0 <= j < 4 && i != j ==> neighbors@[i] != neighbors@[j],
{
    let n0: usize = mod_add_usize(idx, 1usize, n_peers);
    let n1: usize = mod_sub_usize(idx, 1usize, n_peers);
    let n2: usize = mod_add_usize(idx, q, n_peers);
    let n3: usize = mod_sub_usize(idx, q, n_peers);

    proof {
        assert(n0 != idx && n1 != idx && n2 != idx && n3 != idx);
        assert(n0 != n1 && n0 != n2 && n0 != n3 && n1 != n2 && n1 != n3 && n2 != n3);
    }
    [n0, n1, n2, n3]
}

// ===========================================================================
// 5. Top-Level Unbounded Verification Theorems (Callable from Parity Harness)
// ===========================================================================

/// Theorem 1: `ct_sdiv_q32` computes exact truncating division across the Cayley domain.
pub fn verify_ct_sdiv_q32_exact(num: i64, denom: i64) -> (q: i64)
    requires
        16_777_216i64 <= denom <= 33_554_432i64,
        spec_abs_int(num as int) < (denom as int) * 4_294_967_296int,
    ensures
        (q as int) == spec_trunc_div(num as int, denom as int),
{
    ChiralDyadicCell64::ct_sdiv_q32(num, denom)
}

/// Theorem 2: `cayley_so2_q12` is overflow-free across all `i32^3`, satisfies the
/// integer ring identity, and never increases squared Euclidean norm.
pub fn verify_cayley_so2_q12_energy_and_identity(x: i32, y: i32, w_q12: i32) -> (res: (i32, i32))
    ensures
        ({
            let (nx, ny) = res;
            let w: int = spec_clamp_int(w_q12 as int, -4096int, 4096int);
            let s2: int = 16_777_216int;
            let ww: int = w * w;
            (s2 - ww) * (s2 - ww) + (8192int * w) * (8192int * w) == (s2 + ww) * (s2 + ww)
                && (nx as int) * (nx as int) + (ny as int) * (ny as int)
                    <= (x as int) * (x as int) + (y as int) * (y as int)
        }),
{
    ChiralDyadicCell64::cayley_so2_q12(x, y, w_q12)
}

/// Theorem 3a: `viscous_damp` with `nu_q12 > 0` strictly decreases `besov_peak_norm(0)`
/// whenever nonzero and preserves `0` at `0`.
pub fn verify_viscous_damp_strict_besov_decay(
    cell: &mut ChiralDyadicCell64,
    nu_q12: u16,
) -> (norms: (u64, u64))
    ensures
        (norms.0 as int) == spec_besov_norm(*old(cell), 0),
        (norms.1 as int) == spec_besov_norm(*final(cell), 0),
        norms.1 <= norms.0,
        norms.0 == 0u64 ==> norms.1 == 0u64,
        (nu_q12 > 0u16 && norms.0 > 0u64) ==> norms.1 < norms.0,
        spec_l2_energy(*final(cell)) <= spec_l2_energy(*old(cell)),
{
    let before: u64 = cell.besov_peak_norm(0u32);
    cell.viscous_damp(nu_q12);
    let after: u64 = cell.besov_peak_norm(0u32);
    (before, after)
}

/// Theorem 3b: Full chiral dyadic `step()` monotonically preserves `L^2` energy non-increase.
pub fn verify_chiral_step_l2_monotone(
    cell: &mut ChiralDyadicCell64,
    nu_base_q12: u16,
    besov_cap: u64,
    pitch_q12: u16,
)
    ensures
        spec_l2_energy(*final(cell)) <= spec_l2_energy(*old(cell)),
{
    cell.step(nu_base_q12, besov_cap, pitch_q12);
}

/// Theorem 4: Coprime `gcd(n_peers, q) == 1` guarantees `2 * q != n_peers` and yields
/// 4 strictly distinct, in-bounds twisted-torus neighbors `!= idx`.
pub fn verify_helical_torus_coprime_neighbors(
    n_peers: usize,
    q: usize,
    idx: usize,
) -> (res: Option<[usize; 4]>)
    requires
        n_peers >= 5,
        2 <= q <= n_peers - 2,
        idx < n_peers,
    ensures
        match res {
            Some(nb) => {
                2 * (q as int) != (n_peers as int)
                    && (forall|i: int| 0 <= i < 4 ==> (nb@[i] < n_peers && nb@[i] != idx))
                    && (forall|i: int, j: int| 0 <= i < 4 && 0 <= j < 4 && i != j ==> nb@[i] != nb@[j])
            },
            None => true,
        },
{
    let g: usize = gcd_usize(n_peers, q);
    if g != 1usize {
        return None;
    }
    proof {
        if 2 * (q as int) == (n_peers as int) {
            assert(spec_mul(2int, q as int) == (n_peers as int));
            assert(spec_divides(q as int, n_peers as int));
            assert(spec_mul(1int, q as int) == (q as int));
            assert(spec_divides(q as int, q as int));
            assert(spec_divides(q as int, 1int));
            let k: int = choose|k: int| spec_mul(k, q as int) == 1int;
            assert(false) by (nonlinear_arith)
                requires
                    q >= 2,
                    1int == k * (q as int),
            ;
        }
    }
    Some(helical_torus_neighbors(n_peers, q, idx))
}

} // verus!
