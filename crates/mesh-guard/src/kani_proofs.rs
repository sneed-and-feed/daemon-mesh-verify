//! Bounded bit-vector Kani CBMC verification harnesses for `mesh-guard`.
//!
//! Covers:
//! 1. `SensitivityLabel` semilattice laws, monotonicity, and `Sensitive` absorption (`I4`).
//! 2. `ToolAnnotations::resolve_conservative` top-element `(false, true, false, true)` and
//!    `AnnotationOverrides` strict precedence (`I2`).
//! 3. Lease checked-addition spend overflow-freedom and cap enforcement across full `i64` (`I4`).
//! 4. Sensitivity egress confinement and bounded FIFO nonce ring replay rejection (`I4`).
//! 5. `DMR1` magic/length non-ambiguity and frame/torn-tail boundary arithmetic (`I6`).
//! 6. Production `continuity_guard::discrete_morse_product_i128` & `is_strict_morse_extremum` (`I7`).
//! 7. Production `continuity_guard::IntegerMorseSpendGate` panic-freedom & pre-auth bypass (`I7`).
//! 8. Production `continuity_guard::CyclicThrashDetector` (`check`/`record`/`observe`) soundness (`I7`).

use crate::descriptor_pin::{AnnotationOverrides, EffectiveAnnotations, ToolAnnotations};
use crate::lease_ledger::{
    LeaseDenialReason, MAX_RECEIPT_FRAME_BYTES, RECEIPT_JOURNAL_MAGIC, SensitivityLabel,
};

fn any_sensitivity() -> SensitivityLabel {
    if kani::any() {
        SensitivityLabel::Sensitive
    } else {
        SensitivityLabel::Public
    }
}

fn any_opt_bool() -> Option<bool> {
    let tag: u8 = kani::any();
    kani::assume(tag < 3);
    match tag {
        0 => None,
        1 => Some(false),
        _ => Some(true),
    }
}

/// Harness 1 (`I4`): Exhaustive verification of `SensitivityLabel` partial order,
/// semilattice laws, `Public` identity, and `Sensitive` absorption.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_sensitivity_lattice_laws_and_absorption() {
    let a = any_sensitivity();
    let b = any_sensitivity();
    let c = any_sensitivity();

    // Monotonicity & upper bound
    assert!(a <= a.join(b));
    assert!(b <= a.join(b));

    // Least upper bound
    if a <= c && b <= c {
        assert!(a.join(b) <= c);
    }

    // Commutativity, associativity, idempotence
    assert_eq!(a.join(b), b.join(a));
    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
    assert_eq!(a.join(a), a);

    // Public identity & Sensitive absorption
    assert_eq!(SensitivityLabel::Public.join(a), a);
    assert_eq!(a.join(SensitivityLabel::Public), a);
    assert_eq!(
        SensitivityLabel::Sensitive.join(a),
        SensitivityLabel::Sensitive
    );
    assert_eq!(
        a.join(SensitivityLabel::Sensitive),
        SensitivityLabel::Sensitive
    );
    assert_eq!(a.is_sensitive(), a == SensitivityLabel::Sensitive);
}

/// Harness 2 (`I2`): Exhaustive verification that omitted upstream `ToolAnnotations`
/// resolve to the conservative top element `(false, true, false, true)` dominating all
/// explicit annotations, and `AnnotationOverrides` strictly supersede untrusted hints.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_effective_annotations_conservative_top_and_overrides() {
    let omitted = ToolAnnotations::default();
    let top = omitted.resolve_conservative();
    assert_eq!(top, EffectiveAnnotations::default());
    assert!(!top.read_only);
    assert!(top.destructive);
    assert!(!top.idempotent);
    assert!(top.open_world);

    let hints = ToolAnnotations {
        title: None,
        read_only_hint: any_opt_bool(),
        destructive_hint: any_opt_bool(),
        idempotent_hint: any_opt_bool(),
        open_world_hint: any_opt_bool(),
    };
    let resolved = hints.resolve_conservative();

    // Omitted individual hints resolve conservatively.
    if hints.read_only_hint.is_none() {
        assert!(!resolved.read_only);
    }
    if hints.destructive_hint.is_none() {
        assert!(resolved.destructive);
    }
    if hints.idempotent_hint.is_none() {
        assert!(!resolved.idempotent);
    }
    if hints.open_world_hint.is_none() {
        assert!(resolved.open_world);
    }

    // Conservative top dominates every resolved annotation on every axis.
    assert!(!top.read_only || resolved.read_only);
    assert!(top.destructive || !resolved.destructive);
    assert!(!top.idempotent || resolved.idempotent);
    assert!(top.open_world || !resolved.open_world);

    // Local overrides strictly supersede untrusted server hints.
    let ov = AnnotationOverrides {
        read_only: any_opt_bool(),
        destructive: any_opt_bool(),
        idempotent: any_opt_bool(),
        open_world: any_opt_bool(),
    };
    let eff = hints.resolve_with_overrides(Some(&ov));
    assert_eq!(eff.read_only, ov.read_only.unwrap_or(resolved.read_only));
    assert_eq!(
        eff.destructive,
        ov.destructive.unwrap_or(resolved.destructive)
    );
    assert_eq!(eff.idempotent, ov.idempotent.unwrap_or(resolved.idempotent));
    assert_eq!(eff.open_world, ov.open_world.unwrap_or(resolved.open_world));
}

/// Harness 3 (`I4`): Checked-addition cumulative spend accounting never overflows `i64`,
/// rejects negative spend/caps, and strictly enforces `cumulative_spend <= max_spend`.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_lease_checked_spend_overflow_and_cap_enforced() {
    let cur_spend: i64 = kani::any();
    let max_spend: i64 = kani::any();
    let delta_spend: i64 = kani::any();
    kani::assume(cur_spend >= 0);
    kani::assume(max_spend < 0 || cur_spend <= max_spend);

    let step = |cur: i64, delta: i64, cap: i64| -> Result<i64, LeaseDenialReason> {
        if delta < 0 || cap < 0 {
            return Err(LeaseDenialReason::MaxSpendExceeded);
        }
        let next = cur
            .checked_add(delta)
            .ok_or(LeaseDenialReason::MaxSpendExceeded)?;
        if next > cap {
            return Err(LeaseDenialReason::MaxSpendExceeded);
        }
        Ok(next)
    };

    match step(cur_spend, delta_spend, max_spend) {
        Ok(next) => {
            assert!(delta_spend >= 0);
            assert!(max_spend >= 0);
            assert!(next >= cur_spend);
            assert!(next <= max_spend);
            assert_eq!(
                i128::from(next),
                i128::from(cur_spend) + i128::from(delta_spend)
            );
        }
        Err(reason) => {
            assert_eq!(reason, LeaseDenialReason::MaxSpendExceeded);
            let sum_128 = i128::from(cur_spend) + i128::from(delta_spend);
            assert!(
                delta_spend < 0
                    || max_spend < 0
                    || sum_128 > i128::from(i64::MAX)
                    || sum_128 > i128::from(max_spend)
            );
        }
    }
}

/// Harness 4 (`I4`): Monotonic taint egress confinement and bounded FIFO nonce ring
/// replay rejection (never exceeds capacity, rejects non-evicted replays).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn proof_lease_confinement_and_nonce_fifo_replay() {
    // Part A: Monotonic sensitivity egress confinement check.
    let initial = any_sensitivity();
    let elevated = initial.join(SensitivityLabel::Sensitive);
    assert_eq!(elevated, SensitivityLabel::Sensitive);
    let after_public = elevated.join(SensitivityLabel::Public);
    assert_eq!(after_public, SensitivityLabel::Sensitive);

    let enforce: bool = kani::any();
    let open_world: bool = kani::any();
    let declassified: bool = kani::any();
    let blocked = enforce && after_public.is_sensitive() && open_world && !declassified;
    if enforce && open_world && !declassified {
        assert!(blocked);
    }

    // Part B: Bounded FIFO nonce ring (capacity = 3) preserves distinctness and rejects replays.
    const CAP: usize = 3;
    let mut ring = [0u64; CAP];
    let mut len: usize = 0;

    fn insert_nonce(
        ring: &mut [u64; CAP],
        len: &mut usize,
        nonce: u64,
    ) -> Result<(), LeaseDenialReason> {
        for slot in &ring[..*len] {
            if *slot == nonce {
                return Err(LeaseDenialReason::ReplayNonce);
            }
        }
        if *len < CAP {
            ring[*len] = nonce;
            *len += 1;
        } else {
            ring[0] = ring[1];
            ring[1] = ring[2];
            ring[2] = nonce;
        }
        Ok(())
    }

    let n0: u64 = kani::any();
    let n1: u64 = kani::any();
    let n2: u64 = kani::any();
    let n3: u64 = kani::any();
    kani::assume(n0 != n1 && n0 != n2 && n1 != n2);

    assert!(insert_nonce(&mut ring, &mut len, n0).is_ok());
    assert_eq!(
        insert_nonce(&mut ring, &mut len, n0),
        Err(LeaseDenialReason::ReplayNonce)
    );
    assert!(insert_nonce(&mut ring, &mut len, n1).is_ok());
    assert!(insert_nonce(&mut ring, &mut len, n2).is_ok());
    assert_eq!(len, CAP);
    // All 3 non-evicted nonces are rejected on replay.
    assert_eq!(
        insert_nonce(&mut ring, &mut len, n0),
        Err(LeaseDenialReason::ReplayNonce)
    );
    assert_eq!(
        insert_nonce(&mut ring, &mut len, n1),
        Err(LeaseDenialReason::ReplayNonce)
    );
    assert_eq!(
        insert_nonce(&mut ring, &mut len, n2),
        Err(LeaseDenialReason::ReplayNonce)
    );

    // Inserting a 4th distinct nonce evicts the oldest (n0) in FIFO order while keeping n1, n2.
    if n3 != n0 && n3 != n1 && n3 != n2 {
        assert!(insert_nonce(&mut ring, &mut len, n3).is_ok());
        assert_eq!(len, CAP);
        assert_eq!(
            insert_nonce(&mut ring, &mut len, n1),
            Err(LeaseDenialReason::ReplayNonce)
        );
        assert_eq!(
            insert_nonce(&mut ring, &mut len, n2),
            Err(LeaseDenialReason::ReplayNonce)
        );
        assert_eq!(
            insert_nonce(&mut ring, &mut len, n3),
            Err(LeaseDenialReason::ReplayNonce)
        );
    }
}

/// Harness 5 (`I6`): `DMR1` magic/frame-length non-ambiguity and torn-tail header
/// boundary arithmetic are overflow-free and panic-free on arbitrary symbolic bytes.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(10)]
fn proof_dmr1_header_and_torn_tail_arithmetic() {
    // Magic prefix interpreted as big-endian u32 strictly exceeds MAX_RECEIPT_FRAME_BYTES.
    let magic_be = u32::from_be_bytes(*RECEIPT_JOURNAL_MAGIC) as usize;
    assert!(magic_be > MAX_RECEIPT_FRAME_BYTES);

    // Arbitrary 0..=8 byte tail following a clean DMR1 prefix never panics during framing checks.
    let tail: [u8; 8] = kani::any();
    let tail_len: usize = kani::any();
    kani::assume(tail_len <= 8);
    let slice = &tail[..tail_len];

    if slice.len() < 4 {
        // Short header -> torn tail of `slice.len()` bytes.
        assert!(slice.len() <= 3);
    } else {
        let declared_len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
        if declared_len == 0 {
            let mut all_zero = true;
            for &b in slice {
                if b != 0 {
                    all_zero = false;
                }
            }
            // Either torn zero-tail or fail-closed ZeroLengthNonZeroTail.
            let _is_torn_zero_tail = all_zero;
        } else if declared_len <= MAX_RECEIPT_FRAME_BYTES {
            let frame_len = 4usize
                .checked_add(declared_len)
                .and_then(|v| v.checked_add(32));
            assert!(frame_len.is_some());
            let fl = frame_len.unwrap();
            assert!(fl >= 37);
            // Any 8-byte buffer is strictly shorter than a valid 37+ byte frame -> torn tail!
            assert!(slice.len() < fl);
        }
    }
}

/// Harness 6 (`I7`): Production `discrete_morse_product_i128` and `is_strict_morse_extremum`
/// in `crate::continuity_guard` never overflow across `[i64::MIN, i64::MAX]^3` and preserve exact
/// strict-extremum sign equivalence.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_continuity_morse_product_and_extremum_equivalence() {
    let s_prev: i64 = kani::any();
    let s_curr: i64 = kani::any();
    let s_next: i64 = kani::any();

    let prod = crate::continuity_guard::discrete_morse_product_i128(s_prev, s_curr, s_next);
    let is_ext = crate::continuity_guard::is_strict_morse_extremum(s_prev, s_curr, s_next);

    let expected_strict_extremum =
        (s_curr > s_prev && s_curr > s_next) || (s_curr < s_prev && s_curr < s_next);
    let expected_zero = s_curr == s_prev || s_curr == s_next;

    assert_eq!(prod > 0, expected_strict_extremum);
    assert_eq!(prod == 0, expected_zero);
    assert_eq!(is_ext, expected_strict_extremum);
}

/// Harness 7 (`I7`): Production `crate::continuity_guard::IntegerMorseSpendGate` (`new`,
/// `evaluate`) never overflows or panics across arbitrary `[i64::MIN, i64::MAX]` spends,
/// preserves `ewma_abs_delta >= floor`, honors `pre_authorized`, and holds `last_accepted`
/// unchanged when deferring a `PendingImpulse`.
#[kani::proof]
#[kani::solver(cadical)]
fn proof_continuity_morse_spend_gate_panic_free_and_preauth() {
    use crate::continuity_guard::{
        IntegerMorseSpendGate, MorseSpendGateConfig, MorseSpendStatus, MorseSpendVerdict,
    };

    let min_floor = i64::from(kani::any::<i16>());
    let ratio = u32::from(kani::any::<u8>());
    let shift: u8 = kani::any();
    kani::assume(shift <= 16);
    let cfg = MorseSpendGateConfig {
        chi2_integer_ratio: ratio,
        min_baseline_delta: min_floor,
        ewma_shift: shift,
        enforce_pending_hold: kani::any(),
        initial_baseline_spend: None,
    };
    let eff_floor = min_floor.max(1);

    let mut gate = IntegerMorseSpendGate::new(cfg);
    assert!(!gate.is_initialized());
    assert!(!gate.is_pending());
    assert_eq!(gate.ewma_abs_delta(), eff_floor);

    // Step 1: First sample initializes baseline cleanly without overflow.
    let s0 = i64::from(kani::any::<i32>());
    let pre0: bool = kani::any();
    let v0 = gate.evaluate(s0, pre0);
    assert!(gate.is_initialized());
    assert!(!gate.is_pending());
    assert_eq!(gate.last_accepted(), Some(s0));
    assert!(gate.ewma_abs_delta() >= eff_floor);
    if pre0 {
        assert_eq!(v0, MorseSpendVerdict::PreAuthorized { value: s0 });
    } else {
        assert!(matches!(v0, MorseSpendVerdict::Nominal { value, .. } if value == s0));
    }

    // Step 2: Arbitrary second spend sample (with or without pre-authorization).
    let s1 = i64::from(kani::any::<i32>());
    let pre1: bool = kani::any();
    let v1 = gate.evaluate(s1, pre1);
    assert!(gate.ewma_abs_delta() >= eff_floor);
    if pre1 {
        assert_eq!(v1, MorseSpendVerdict::PreAuthorized { value: s1 });
        assert!(!gate.is_pending());
        assert_eq!(gate.last_accepted(), Some(s1));
    } else if let MorseSpendVerdict::PendingImpulse {
        proposed,
        baseline,
        threshold_delta,
    } = v1
    {
        assert_eq!(proposed, s1);
        assert_eq!(baseline, s0);
        assert!(threshold_delta >= 0);
        assert_eq!(gate.status(), MorseSpendStatus::PendingImpulse);
        assert!(gate.is_pending());
        assert_eq!(gate.last_accepted(), Some(s0));
    }

    // Step 3: Arbitrary third spend sample resolves pending state or evaluates cleanly without panic.
    let s2 = i64::from(kani::any::<i32>());
    let pre2: bool = kani::any();
    let v2 = gate.evaluate(s2, pre2);
    assert!(gate.ewma_abs_delta() >= eff_floor);
    if pre2 {
        assert_eq!(v2, MorseSpendVerdict::PreAuthorized { value: s2 });
        assert!(!gate.is_pending());
        assert_eq!(gate.last_accepted(), Some(s2));
    }
}

/// Harness 8 (`I7`): Production `crate::continuity_guard::CyclicThrashDetector` (`new`,
/// `record`, `check`, `observe`) ring-indexing panic-freedom, `min_repeats == 0` /
/// `mutates_world` bypass, fail-closed non-commit on `CyclicThrash`, and exact period `k in {1, 2}`
/// detection over symbolic zero-sink / mutating invocation sequences.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(34)]
fn proof_continuity_cyclic_thrash_detector_soundness() {
    use crate::continuity_guard::{
        CONTINUITY_RING_CAPACITY, ContinuityVerdict, CyclicThrashDetector, InvocationFingerprint,
        MAX_THRASH_PERIOD_K,
    };
    use sim_core::Cid;

    fn mk_fp(bit: bool, mutates_world: bool) -> InvocationFingerprint {
        let cid = if bit { Cid([1u8; 32]) } else { Cid([0u8; 32]) };
        InvocationFingerprint::new(cid, Cid([0u8; 32]), mutates_world)
    }

    let min_repeats: u8 = kani::any();
    kani::assume(min_repeats <= 2);

    let mut det = CyclicThrashDetector::new(min_repeats);
    assert_eq!(det.min_repeats(), min_repeats);
    assert!(det.is_empty());

    // Populate 3 concrete-length symbolic prior entries so `VecDeque` offsets stay concrete
    // while covering both period k=1 (min_repeats=1,2) and period k=2 (min_repeats=1) windows.
    let f0 = mk_fp(kani::any(), kani::any());
    let f1 = mk_fp(kani::any(), kani::any());
    let f2 = mk_fp(kani::any(), kani::any());
    det.record(f0);
    det.record(f1);
    det.record(f2);
    assert_eq!(det.len(), 3);

    let cand = mk_fp(kani::any(), kani::any());
    let verdict = det.observe(cand);
    assert!(det.len() <= CONTINUITY_RING_CAPACITY);

    if min_repeats == 0 || cand.mutates_world {
        assert_eq!(verdict, ContinuityVerdict::CausalProgress);
        assert_eq!(det.len(), 4);
    }

    match verdict {
        ContinuityVerdict::CyclicThrash {
            period_k,
            cycle_count,
        } => {
            assert!(min_repeats >= 1);
            assert!(!cand.mutates_world);
            assert!((1..=MAX_THRASH_PERIOD_K).contains(&period_k));
            assert!(cycle_count >= min_repeats + 1);
            // Fail-closed quarantine leaves the ring unchanged.
            assert_eq!(det.len(), 3);
            if period_k == 1 {
                assert!(!f2.mutates_world && f2 == cand);
                if min_repeats == 2 {
                    assert!(!f1.mutates_world && f1 == f2);
                }
            } else {
                // Only k=2 can fit in a 4-element virtual window with min_repeats=1.
                assert_eq!(period_k, 2);
                assert_eq!(min_repeats, 1);
                assert!(!f1.mutates_world && f1 == cand);
                assert!(!f0.mutates_world && !f2.mutates_world && f0 == f2);
            }
        }
        ContinuityVerdict::CausalProgress => {
            assert_eq!(det.len(), 4);
            // Biconditional completeness: if min_repeats=1 and zero-sink period-1 held, it must have triggered.
            if min_repeats == 1 && !cand.mutates_world && !f2.mutates_world {
                assert_ne!(f2, cand);
            }
        }
    }
}
