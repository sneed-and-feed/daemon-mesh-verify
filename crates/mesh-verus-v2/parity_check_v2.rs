#![forbid(unsafe_code)]
//! Zero-dependency compiled Verus v2 golden-vector parity harness.
//!
//! Links directly against the `verus --compile` artifact (`libmesh_verus_v2.rlib`) and
//! executes the exact verified Rust functions across `guard_proofs`, `oracle_proofs`,
//! `radio_proofs`, and `chiral_proofs` against comprehensive deterministic golden test vectors.

extern crate mesh_verus_v2;

use mesh_verus_v2::chiral_proofs::{
    ChiralDyadicCell64, gcd_usize, helical_torus_neighbors,
    verify_cayley_so2_q12_energy_and_identity, verify_chiral_step_l2_monotone,
    verify_ct_recip_octave_q54_exact, verify_ct_sdiv_q32_exact,
    verify_helical_torus_coprime_neighbors, verify_viscous_damp_strict_besov_decay,
};
use mesh_verus_v2::guard_proofs::{
    AnnotationOverrides, CONTINUITY_RING_CAPACITY, ContinuityVerdict, CyclicThrashDetector,
    DMR1_MAGIC_0, DMR1_MAGIC_1, DMR1_MAGIC_2, DMR1_MAGIC_3, Dmr1Error, EffectiveAnnotations,
    InvocationFingerprint, LeaseDenial, LeaseLedgerModel, SensitivityLabel, ToolAnnotations,
    compute_dmr1_chain_tag, encode_dmr1_frame, parse_dmr1_journal,
    verify_continuity_cyclic_thrash_soundness, verify_effective_annotations_conservative_top,
    verify_lease_checked_spend_and_nonce_fifo,
};
use mesh_verus_v2::oracle_proofs::{
    abs_diff_i64, median_floor_sorted_i64, midpoint_floor_i64, select_inlier_quorum,
    verify_integer_median_no_overflow_and_bounded,
};
use mesh_verus_v2::radio_proofs::{
    DedupeKey, DedupeRing, KISS_CMD_DATA, KISS_FEND, KISS_FESC, KISS_TFEND, KISS_TFESC, KissError,
    KissStreamDecoder, RadioFragment, RadioReassemblyError, ReassemblyTable,
    exec_kiss_chunked_roundtrip, kiss_encode_frame, verify_reassembly_and_dedupe_bounds,
};

fn check_guard_vectors() -> usize {
    let mut count = 0usize;

    // 1. Sensitivity lattice (I4)
    let labels = [SensitivityLabel::Public, SensitivityLabel::Sensitive];
    for &a in &labels {
        for &b in &labels {
            let j = a.join(b);
            let expected = match (a, b) {
                (SensitivityLabel::Public, SensitivityLabel::Public) => SensitivityLabel::Public,
                _ => SensitivityLabel::Sensitive,
            };
            assert_eq!(j, expected);
            count += 1;
        }
    }
    assert_eq!(
        SensitivityLabel::Sensitive.join(SensitivityLabel::Public),
        SensitivityLabel::Sensitive
    );
    assert!(SensitivityLabel::Sensitive.is_sensitive());
    assert!(!SensitivityLabel::Public.is_sensitive());
    count += 1;

    // 2. Conservative top annotations (I2)
    let omitted = ToolAnnotations::omitted();
    let top = omitted.resolve_conservative();
    assert_eq!(
        top,
        EffectiveAnnotations {
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        }
    );
    let hints = ToolAnnotations {
        read_only_hint: Some(true),
        destructive_hint: Some(false),
        idempotent_hint: Some(true),
        open_world_hint: Some(false),
    };
    let ov = AnnotationOverrides {
        read_only: Some(false),
        destructive: None,
        idempotent: None,
        open_world: Some(true),
    };
    let eff = verify_effective_annotations_conservative_top(hints, ov);
    assert_eq!(
        eff,
        EffectiveAnnotations {
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: true,
        }
    );
    count += 2;

    // 3. Lease checked spend + FIFO nonce ring (I4)
    let mut ledger = LeaseLedgerModel::new(1_000, true, 3);
    let (r1, replay1) = verify_lease_checked_spend_and_nonce_fifo(&mut ledger, 400, false, false, 101);
    assert_eq!(r1, Ok(400));
    assert_eq!(replay1, Err(LeaseDenial::ReplayNonce));
    assert_eq!(ledger.cumulative_spend_cents, 400);

    // Negative spend & overflow rejected atomically
    assert_eq!(
        ledger.reserve(-1, false, true, Some(102)),
        Err(LeaseDenial::MaxSpendExceeded)
    );
    assert_eq!(
        ledger.reserve(i64::MAX, false, true, Some(102)),
        Err(LeaseDenial::MaxSpendExceeded)
    );
    assert_eq!(
        ledger.reserve(601, false, true, Some(102)),
        Err(LeaseDenial::MaxSpendExceeded)
    );
    assert_eq!(ledger.cumulative_spend_cents, 400);
    assert!(!ledger.has_consumed_nonce(102));

    // Fill FIFO ring to capacity 3 and confirm FIFO eviction of 101 on 4th distinct nonce
    assert_eq!(ledger.reserve(200, false, false, Some(102)), Ok(600));
    assert_eq!(ledger.reserve(200, false, false, Some(103)), Ok(800));
    assert_eq!(ledger.nonce_ring.len(), 3);
    assert_eq!(ledger.reserve(0, false, false, Some(101)), Err(LeaseDenial::ReplayNonce));
    assert_eq!(ledger.reserve(100, false, false, Some(104)), Ok(900));
    assert_eq!(ledger.nonce_ring.len(), 3);
    assert!(!ledger.has_consumed_nonce(101));
    assert!(ledger.has_consumed_nonce(102));
    assert!(ledger.has_consumed_nonce(103));
    assert!(ledger.has_consumed_nonce(104));

    // Sensitivity elevation confinement (never downgrades)
    assert_eq!(
        ledger.elevate_sensitivity(SensitivityLabel::Sensitive),
        SensitivityLabel::Sensitive
    );
    assert_eq!(
        ledger.elevate_sensitivity(SensitivityLabel::Public),
        SensitivityLabel::Sensitive
    );
    assert_eq!(
        ledger.reserve(50, true, false, Some(105)),
        Err(LeaseDenial::SensitiveEgressBlocked)
    );
    assert_eq!(ledger.reserve(50, true, true, Some(105)), Ok(950));
    count += 10;

    // 4. DMR1 causal receipt journal torn-tail idempotence (I6)
    let mut clean: Vec<u8> = vec![DMR1_MAGIC_0, DMR1_MAGIC_1, DMR1_MAGIC_2, DMR1_MAGIC_3];
    let p1 = b"receipt-seq-1";
    let t1 = compute_dmr1_chain_tag(0, 1, p1);
    clean.extend_from_slice(&encode_dmr1_frame(p1, t1));
    let p2 = b"receipt-seq-2-longer-payload";
    let t2 = compute_dmr1_chain_tag(t1, 2, p2);
    clean.extend_from_slice(&encode_dmr1_frame(p2, t2));

    let clean_parsed = parse_dmr1_journal(&clean).expect("clean DMR1 parses");
    assert_eq!(clean_parsed.records.len(), 2);
    assert_eq!(clean_parsed.tip_seq, 2);
    assert_eq!(clean_parsed.tip_chain_tag, t2);
    assert_eq!(clean_parsed.valid_end_offset, clean.len());
    assert_eq!(clean_parsed.torn_tail_bytes, 0);

    let torn_tails: [Vec<u8>; 4] = [
        vec![0x00, 0x00],                              // 2-byte truncated header
        vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00],      // all-zero torn tail
        vec![0x00, 0x00, 0x00, 0x20, 0xAA, 0xBB],      // truncated 32-byte payload frame
        encode_dmr1_frame(b"incomplete-3rd-frame", 7)[..15].to_vec(),
    ];
    for tail in &torn_tails {
        let mut combined = clean.clone();
        combined.extend_from_slice(tail);
        let parsed = parse_dmr1_journal(&combined).expect("torn tail recovers cleanly");
        assert_eq!(parsed.records, clean_parsed.records);
        assert_eq!(parsed.tip_seq, clean_parsed.tip_seq);
        assert_eq!(parsed.tip_chain_tag, clean_parsed.tip_chain_tag);
        assert_eq!(parsed.valid_end_offset, clean.len());
        assert_eq!(parsed.torn_tail_bytes, tail.len());

        // Truncating to valid_end_offset yields identical clean replay (idempotent)
        let truncated = &combined[..parsed.valid_end_offset];
        let replayed = parse_dmr1_journal(truncated).expect("truncated replay");
        assert_eq!(replayed, clean_parsed);
        count += 1;
    }

    // Tampered committed frame & corrupt magic fail closed
    let mut bad_magic = clean.clone();
    bad_magic[0] ^= 0x01;
    assert_eq!(parse_dmr1_journal(&bad_magic), Err(Dmr1Error::InvalidMagic));
    let mut tampered = clean.clone();
    tampered[10] ^= 0x80;
    assert_eq!(parse_dmr1_journal(&tampered), Err(Dmr1Error::ChainHashMismatch));
    count += 2;

    // 5. Behavioral Continuity Cyclic Thrash Detector (I7, aligned with w1-guard-i7)
    let fp = |tool: u64, args: u64, mutates: bool| InvocationFingerprint {
        tool_cid: tool,
        args_cid: args,
        state_progress_digest: None,
        mutates_world: mutates,
    };

    // Period k=2 thrash with min_repeats=2: A, B, A, B, A, B -> triggers on 6th call (cycle_count=3)
    let mut det = CyclicThrashDetector::new(2);
    let a = fp(1, 10, false);
    let b = fp(2, 20, false);
    assert_eq!(verify_continuity_cyclic_thrash_soundness(&mut det, a), ContinuityVerdict::CausalProgress);
    assert_eq!(verify_continuity_cyclic_thrash_soundness(&mut det, b), ContinuityVerdict::CausalProgress);
    assert_eq!(verify_continuity_cyclic_thrash_soundness(&mut det, a), ContinuityVerdict::CausalProgress);
    assert_eq!(verify_continuity_cyclic_thrash_soundness(&mut det, b), ContinuityVerdict::CausalProgress);
    assert_eq!(verify_continuity_cyclic_thrash_soundness(&mut det, a), ContinuityVerdict::CausalProgress);
    let ring_len_before = det.ring.len();
    assert_eq!(
        verify_continuity_cyclic_thrash_soundness(&mut det, b),
        ContinuityVerdict::CyclicThrash {
            period_k: 2,
            cycle_count: 3,
        }
    );
    // observe() does not commit quarantined thrash call
    assert_eq!(det.ring.len(), ring_len_before);

    // Mutating call breaks zero-sink cycle
    let mut_b = fp(2, 20, true);
    assert_eq!(
        verify_continuity_cyclic_thrash_soundness(&mut det, mut_b),
        ContinuityVerdict::CausalProgress
    );

    // Ring wraparound past CONTINUITY_RING_CAPACITY (16) stays bounded and detects k=1 thrash
    let mut det_wrap = CyclicThrashDetector::new(2);
    for i in 0..20u64 {
        let v = det_wrap.observe(fp(100 + i, i, false));
        assert_eq!(v, ContinuityVerdict::CausalProgress);
        assert!(det_wrap.ring.len() <= CONTINUITY_RING_CAPACITY);
    }
    let rep = fp(999, 1, false);
    assert_eq!(det_wrap.observe(rep), ContinuityVerdict::CausalProgress);
    assert_eq!(det_wrap.observe(rep), ContinuityVerdict::CausalProgress);
    assert_eq!(
        det_wrap.observe(rep),
        ContinuityVerdict::CyclicThrash {
            period_k: 1,
            cycle_count: 3,
        }
    );
    count += 6;

    count
}

fn check_oracle_vectors() -> usize {
    let mut count = 0usize;

    // Boundary pairs covering full [i64::MIN, i64::MAX]
    let pairs: [(i64, i64); 12] = [
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MAX),
        (i64::MIN, i64::MAX),
        (i64::MAX, i64::MIN),
        (i64::MIN, i64::MIN + 1),
        (i64::MAX - 1, i64::MAX),
        (-1, 0),
        (-1, -2),
        (0, 1),
        (-100, 100),
        (-99, 100),
        (42, 42),
    ];
    for &(a, b) in &pairs {
        let m = midpoint_floor_i64(a, b);
        let expected = (i128::from(a) + i128::from(b)).div_euclid(2) as i64;
        assert_eq!(m, expected);
        assert!(a.min(b) <= m && m <= a.max(b));
        let d = abs_diff_i64(a, b);
        assert_eq!(d, a.abs_diff(b));
        count += 1;
    }

    // Quorum selection with Byzantine extreme outliers at i64::MIN and i64::MAX
    let sorted = [i64::MIN, 99_990, 100_000, 100_005, 100_010, i64::MAX];
    let (mid, rep_opt) =
        verify_integer_median_no_overflow_and_bounded(i64::MIN, i64::MAX, &sorted, 3, 25);
    assert_eq!(mid, -1);
    let rep = rep_opt.expect("4-of-6 inlier cluster must succeed");
    assert_eq!(rep.inlier_count, 4);
    assert_eq!(rep.min_inlier, 99_990);
    assert_eq!(rep.max_inlier, 100_010);
    assert_eq!(rep.dispersion, 20);
    assert_eq!(rep.consensus_value, 100_002);
    assert_eq!(median_floor_sorted_i64(&[99_990, 100_000, 100_005, 100_010]), 100_002);

    // Dispersion violation returns None
    assert!(select_inlier_quorum(&[10, 100, 500], 2, 50).is_none());
    // Quorum 0 returns None
    assert!(select_inlier_quorum(&[10, 10, 10], 0, 100).is_none());
    count += 3;

    count
}

fn check_radio_vectors() -> usize {
    let mut count = 0usize;

    // 1. KISS escape/unescape bijection across tricky payloads and chunk sizes 1..=16
    let tricky = [
        0x00u8, KISS_FEND, 0x11, KISS_FESC, KISS_TFEND, KISS_TFESC, KISS_FEND, KISS_FESC, 0xFF,
    ];
    let encoded = kiss_encode_frame(&tricky);
    assert_eq!(encoded[0], KISS_FEND);
    assert_eq!(encoded[1], KISS_CMD_DATA);
    assert_eq!(encoded[encoded.len() - 1], KISS_FEND);
    assert!(!encoded[1..encoded.len() - 1].contains(&KISS_FEND));
    for chunk_size in 1..=16usize {
        let recovered = exec_kiss_chunked_roundtrip(&tricky, chunk_size);
        assert_eq!(recovered.as_slice(), tricky.as_slice());
        count += 1;
    }

    // Bad escape sequence & oversized frame fail closed
    let mut dec = KissStreamDecoder::with_max_frame_bytes(4);
    assert_eq!(
        dec.push_bytes(&[KISS_FEND, KISS_CMD_DATA, KISS_FESC, 0x99, KISS_FEND]),
        Err(KissError::InvalidEscapeOctet(0x99))
    );
    assert!(!dec.has_pending_partial());
    assert_eq!(
        dec.push_bytes(&[KISS_FEND, KISS_CMD_DATA, 1, 2, 3, 4, 5, KISS_FEND]),
        Err(KissError::FrameTooLarge)
    );
    count += 2;

    // 2. DedupeRing & ReassemblyTable bounds + conflict rejection + out-of-order reassembly
    let mut ring = DedupeRing::new(2);
    let k1 = DedupeKey { kind: 1, msg_id: 1, digest64: 11 };
    let k2 = DedupeKey { kind: 1, msg_id: 2, digest64: 22 };
    let k3 = DedupeKey { kind: 1, msg_id: 3, digest64: 33 };
    assert!(ring.insert(k1));
    assert!(!ring.insert(k1));
    assert!(ring.insert(k2));
    assert!(ring.insert(k3));
    assert_eq!(ring.len(), 2);
    assert!(!ring.contains(k1));
    assert!(ring.contains(k2));
    assert!(ring.contains(k3));
    count += 2;

    let mut table = ReassemblyTable::with_limits(2, 8);
    let f0 = RadioFragment {
        kind: 2,
        msg_id: 42,
        frag_idx: 0,
        frag_total: 3,
        payload: vec![1, 2, 3, 4],
    };
    let f1 = RadioFragment {
        kind: 2,
        msg_id: 42,
        frag_idx: 1,
        frag_total: 3,
        payload: vec![5, 6, 7, 8],
    };
    let f2 = RadioFragment {
        kind: 2,
        msg_id: 42,
        frag_idx: 2,
        frag_total: 3,
        payload: vec![9, 10],
    };

    // Out-of-order f2, idempotent duplicate f2, conflict checks, then complete
    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f2.clone()), Ok(None));
    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f2.clone()), Ok(None));
    assert_eq!(table.inflight_len(), 1);

    // Conflicting frag_total rejected
    let bad_total = RadioFragment {
        kind: 2,
        msg_id: 42,
        frag_idx: 0,
        frag_total: 4,
        payload: vec![1, 2, 3, 4],
    };
    assert_eq!(
        verify_reassembly_and_dedupe_bounds(&mut table, bad_total),
        Err(RadioReassemblyError::ConflictingFragTotal)
    );

    // Conflicting payload for frag_idx=2 rejected
    let bad_payload = RadioFragment {
        kind: 2,
        msg_id: 42,
        frag_idx: 2,
        frag_total: 3,
        payload: vec![9, 99],
    };
    assert_eq!(
        verify_reassembly_and_dedupe_bounds(&mut table, bad_payload),
        Err(RadioReassemblyError::ConflictingPayload)
    );

    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f0.clone()), Ok(None));
    let assembled = verify_reassembly_and_dedupe_bounds(&mut table, f1.clone())
        .expect("completes")
        .expect("message emitted");
    assert_eq!(assembled.payload, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(assembled.fragment_count, 3);
    assert_eq!(table.inflight_len(), 0);
    assert_eq!(table.dedupe_len(), 1);

    // Flood retransmission is suppressed by DedupeRing
    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f0), Ok(None));
    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f1), Ok(None));
    assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, f2), Ok(None));
    assert_eq!(table.deduped_count, 1);

    // Eviction enforces max_inflight = 2 across 5 distinct incomplete messages
    for id in 100u16..105u16 {
        let partial = RadioFragment {
            kind: 1,
            msg_id: id,
            frag_idx: 0,
            frag_total: 2,
            payload: vec![0xAA, 0xBB],
        };
        assert_eq!(verify_reassembly_and_dedupe_bounds(&mut table, partial), Ok(None));
        assert!(table.inflight_len() <= 2);
    }
    assert_eq!(table.inflight_len(), 2);
    count += 8;

    count
}

fn cell_l2_i128(c: &ChiralDyadicCell64) -> i128 {
    let mut sum = 0i128;
    for i in 0..8 {
        let up = i128::from(c.u_plus[i]);
        let um = i128::from(c.u_minus[i]);
        sum += up * up + um * um;
    }
    sum
}

fn check_chiral_vectors() -> usize {
    let mut count = 0usize;

    // 0. Layout and alignment of ChiralDyadicCell64
    assert_eq!(core::mem::size_of::<ChiralDyadicCell64>(), 64);
    assert_eq!(core::mem::align_of::<ChiralDyadicCell64>(), 64);
    count += 1;

    // 1. ct_abs_u64 & ct_div_pow2_12 edge cases (including negative floor-stall check)
    for &x in &[i32::MIN, i32::MIN + 1, -4097, -4096, -4095, -1, 0, 1, 4096, i32::MAX] {
        assert_eq!(ChiralDyadicCell64::ct_abs_u64(x), x.unsigned_abs() as u64);
        count += 1;
    }
    for &p in &[
        i64::MIN,
        i64::MIN + 4095,
        -8192,
        -4097,
        -4096,
        -4095,
        -1,
        0,
        1,
        4095,
        4096,
        4097,
        i64::MAX,
    ] {
        assert_eq!(ChiralDyadicCell64::ct_div_pow2_12(p), p / 4096);
        count += 1;
    }

    // 2. ct_sdiv_q32 exact truncating division parity over Cayley denominator range
    let denoms = [16_777_216i64, 19_657_025i64, 25_000_000i64, 33_554_432i64];
    for &d in &denoms {
        let max_mag = d * 4_294_967_295i64 + (d - 1);
        let nums = [
            0i64,
            1,
            -1,
            d - 1,
            -(d - 1),
            d,
            -d,
            d + 1,
            -(d + 1),
            d * 1_000_000 + 123_456,
            -(d * 1_000_000 + 123_456),
            max_mag,
            -max_mag,
        ];
        for &n in &nums {
            let q = verify_ct_sdiv_q32_exact(n, d);
            assert_eq!(q, n / d);
            count += 1;
        }
    }

    // 2b. ct_trunc_shr24 & ct_trunc_shr30 exact truncating shift parity
    let shr24_cases = [
        i64::MIN,
        -(1i64 << 54),
        -(1i64 << 24) - 1,
        -(1i64 << 24),
        -(1i64 << 24) + 1,
        -1,
        0,
        1,
        (1i64 << 24) - 1,
        1i64 << 24,
        (1i64 << 24) + 1,
        1i64 << 54,
        i64::MAX,
    ];
    for &v in &shr24_cases {
        assert_eq!(ChiralDyadicCell64::ct_trunc_shr24(v), v / (1i64 << 24));
        count += 1;
    }
    let shr30_cases = [
        i64::MIN,
        -(1i64 << 62),
        -(1i64 << 30) - 1,
        -(1i64 << 30),
        -(1i64 << 30) + 1,
        -1,
        0,
        1,
        (1i64 << 30) - 1,
        1i64 << 30,
        (1i64 << 30) + 1,
        1i64 << 62,
        i64::MAX,
    ];
    for &v in &shr30_cases {
        assert_eq!(ChiralDyadicCell64::ct_trunc_shr30(v), v / (1i64 << 30));
        count += 1;
    }

    // 2c. ct_recip_octave_q54 exact floor(2^54 / d) parity across boundaries, midpoint & sweep
    let recip_boundaries: [u32; 13] = [
        1u32 << 24,
        (1u32 << 24) + 1,
        (1u32 << 24) + 2,
        19_657_025, // 4096^2 + 1697^2 (45-deg Cayley denominator)
        20_971_520,
        25_165_823, // midpoint - 1
        25_165_824, // exact octave midpoint 1.5 * 2^24
        25_165_825, // midpoint + 1
        29_360_128,
        33_554_430,
        33_554_431,
        1u32 << 25,
        (1u32 << 24) + 123_456,
    ];
    for &d in &recip_boundaries {
        let r = verify_ct_recip_octave_q54_exact(d);
        let expected = ((1u64 << 54) / u64::from(d)) as u32;
        assert_eq!(r, expected);
        assert!(u64::from(d) * u64::from(r) <= (1u64 << 54));
        assert!(u64::from(d) * (u64::from(r) + 1) > (1u64 << 54));
        count += 1;
    }
    // Sample 65 evenly spaced points across [2^24, 2^25]
    for step in 0u32..=64u32 {
        let d = (1u32 << 24) + step * (1u32 << 18);
        let r = verify_ct_recip_octave_q54_exact(d);
        let expected = ((1u64 << 54) / u64::from(d)) as u32;
        assert_eq!(r, expected);
        count += 1;
    }

    // 3. cayley_so2_q12 corner cases: (0, i32::MIN), (i32::MIN, i32::MIN), and full sweep
    let (rx90, ry90) = verify_cayley_so2_q12_energy_and_identity(0, i32::MIN, 4096);
    assert_eq!((rx90, ry90), (i32::MAX, 0));
    assert!(
        i128::from(rx90) * i128::from(rx90) + i128::from(ry90) * i128::from(ry90)
            <= i128::from(i32::MIN) * i128::from(i32::MIN)
    );
    let (rx45, ry45) = verify_cayley_so2_q12_energy_and_identity(i32::MIN, i32::MIN, 1697);
    assert_eq!(ry45, i32::MIN);
    assert!(
        i128::from(rx45) * i128::from(rx45) + i128::from(ry45) * i128::from(ry45)
            <= 2 * i128::from(i32::MIN) * i128::from(i32::MIN)
    );
    count += 2;

    let coords = [
        (0, i32::MIN),
        (i32::MIN, 0),
        (i32::MIN, i32::MIN),
        (i32::MAX, i32::MAX),
        (i32::MIN, i32::MAX),
        (100_000, -50_000),
        (-1, -1),
        (0, 0),
    ];
    let ws = [-10_000, -4096, -1697, -1, 0, 1, 1697, 4096, 10_000];
    for &(x, y) in &coords {
        for &w in &ws {
            let (nx, ny) = verify_cayley_so2_q12_energy_and_identity(x, y, w);
            let e0 = i128::from(x) * i128::from(x) + i128::from(y) * i128::from(y);
            let e1 = i128::from(nx) * i128::from(nx) + i128::from(ny) * i128::from(ny);
            assert!(e1 <= e0);
            let wc = ChiralDyadicCell64::ct_clamp_i64(i64::from(w), -4096, 4096) as i32;
            let w2 = (wc * wc) as u32;
            let d = (1u32 << 24) + w2;
            let r = ((1u64 << 54) / u64::from(d)) as u32;
            let n1 = (1u32 << 24) - w2;
            let n2 = 8192i32 * wc;
            let c_q30 = ((u64::from(n1) * u64::from(r)) >> 24) as i32;
            let s_q30 = ((i64::from(n2) * i64::from(r)) / (1i64 << 24)) as i32;
            assert!(
                i128::from(c_q30) * i128::from(c_q30) + i128::from(s_q30) * i128::from(s_q30)
                    <= (1i128 << 60)
            );
            let vx = i64::from(c_q30) * i64::from(x) - i64::from(s_q30) * i64::from(y);
            let vy = i64::from(s_q30) * i64::from(x) + i64::from(c_q30) * i64::from(y);
            let exp_x = (vx / (1i64 << 30)).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            let exp_y = (vy / (1i64 << 30)).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            assert_eq!((nx, ny), (exp_x, exp_y));
            let n1_128 = i128::from(n1);
            let n2_128 = i128::from(n2);
            let d_128 = i128::from(d);
            assert_eq!(n1_128 * n1_128 + n2_128 * n2_128, d_128 * d_128);
            count += 1;
        }
    }

    // 4. viscous_damp strict Besov B^0 decay & negative-lane convergence to ZERO
    let mut neg_unit = ChiralDyadicCell64 {
        u_plus: [-1; 8],
        u_minus: [-1; 8],
    };
    let (b0, b1) = verify_viscous_damp_strict_besov_decay(&mut neg_unit, 1);
    assert_eq!(b0, 16);
    assert_eq!(b1, 0);
    assert_eq!(neg_unit, ChiralDyadicCell64::zero());
    // Stays 0 at 0
    let (z0, z1) = verify_viscous_damp_strict_besov_decay(&mut neg_unit, 1);
    assert_eq!((z0, z1), (0, 0));

    let mut damp_cell = ChiralDyadicCell64 {
        u_plus: [-500, 1_000, -250, 75, -10, 3, -2, -1],
        u_minus: [-1, -2, -3, -4, -5, -6, -7, -8],
    };
    // Verify besov_peak_norm s_shift clamping above 2
    assert_eq!(damp_cell.besov_peak_norm(2), damp_cell.besov_peak_norm(10));
    assert_eq!(damp_cell.besov_peak_norm(2), damp_cell.besov_peak_norm(u32::MAX));
    let mut prev_norm = damp_cell.besov_peak_norm(0);
    let mut iters = 0usize;
    while prev_norm > 0 {
        let (before, after) = verify_viscous_damp_strict_besov_decay(&mut damp_cell, 64);
        assert_eq!(before, prev_norm);
        assert!(after < before);
        prev_norm = after;
        iters += 1;
        assert!(iters < 512);
    }
    assert_eq!(damp_cell, ChiralDyadicCell64::zero());
    count += 4;

    // 5. Full step() L^2 energy monotonicity across extreme & mixed states
    let mut extreme = ChiralDyadicCell64 {
        u_plus: [i32::MIN, i32::MAX, -1_000_000, 500_000, i32::MIN, 0, -42, 1_234_567],
        u_minus: [i32::MAX, i32::MIN, 2_000_000, -750_000, i32::MAX, -1, 42, -9_876_543],
    };
    let mut prev_e = cell_l2_i128(&extreme);
    for step_idx in 0..16u16 {
        verify_chiral_step_l2_monotone(&mut extreme, 16, 1_000_000, (step_idx * 257) % 4097);
        let cur_e = cell_l2_i128(&extreme);
        assert!(cur_e <= prev_e);
        prev_e = cur_e;
        count += 1;
    }
    let mut zero_cell = ChiralDyadicCell64::zero();
    verify_chiral_step_l2_monotone(&mut zero_cell, 32, 1000, 2048);
    assert_eq!(zero_cell, ChiralDyadicCell64::zero());
    count += 1;

    // 6. Helical torus 4-regular neighbors & coprime verification
    assert_eq!(gcd_usize(6, 3), 3);
    assert_eq!(verify_helical_torus_coprime_neighbors(6, 3, 0), None);
    for n_peers in 5..=17usize {
        for q in 2..=(n_peers - 2) {
            let coprime = gcd_usize(n_peers, q) == 1;
            for idx in 0..n_peers {
                let opt = verify_helical_torus_coprime_neighbors(n_peers, q, idx);
                if coprime {
                    let nb = opt.expect("coprime q must yield 4 neighbors");
                    assert_eq!(nb, helical_torus_neighbors(n_peers, q, idx));
                    assert_eq!(nb[0], (idx + 1) % n_peers);
                    assert_eq!(nb[1], (idx + n_peers - 1) % n_peers);
                    assert_eq!(nb[2], (idx + q) % n_peers);
                    assert_eq!(nb[3], (idx + n_peers - q) % n_peers);
                    for i in 0..4 {
                        assert!(nb[i] < n_peers && nb[i] != idx);
                        for j in (i + 1)..4 {
                            assert_ne!(nb[i], nb[j]);
                        }
                    }
                } else {
                    assert_eq!(opt, None);
                }
            }
            count += 1;
        }
    }

    count
}

fn main() {
    let g = check_guard_vectors();
    let o = check_oracle_vectors();
    let r = check_radio_vectors();
    let c = check_chiral_vectors();
    println!(
        "[PASS] mesh-verus-v2 compiled golden parity: guard={g} vectors, oracle={o} vectors, radio={r} vectors, chiral={c} vectors (total={} PASS)",
        g + o + r + c
    );
}
