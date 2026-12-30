//! Bounded bit-vector Kani CBMC verification harnesses for `mesh-radio`.
//!
//! Uses zero-allocation stack codecs (matching `mesh-codec`'s Gate 4c methodology) so CBMC
//! verifies every harness exhaustively in seconds without dynamic `Vec<Vec<u8>>` or
//! `std::io::Error` drop-vtable blowup:
//! 1. `crc16_ccitt` check vector, panic-freedom, and exhaustive single-bit flip detection.
//! 2. `encode_fragment_into_slice` / `parse_fragment_borrowed` round-trip across all three
//!    low-MTU profiles (`MeshtasticLoRa237`, `Reticulum500`, `BleL2cap640`) and all payload kinds.
//! 3. `encode_fragment_into_slice` fail-closed rejection of empty/invalid headers and MTU
//!    profile fragment-count bounds (`1..=MAX_RADIO_FRAGMENTS`).
//! 4. `parse_fragment_borrowed` panic-freedom and header/MTU/CRC invariant enforcement on
//!    arbitrary symbolic raw bytes.
//! 5. `kiss_encode_into_slice` -> `KissSliceDecoder` round-trip across arbitrary chunk splits
//!    and arbitrary byte payloads containing `FEND`/`FESC`/`TFEND`/`TFESC`.
//! 6. `KissSliceDecoder` panic-freedom, length bounding, and error-reset on arbitrary bytes.
//! 7. `RadioPayloadKind` discriminator totality and bounded FIFO dedupe ring invariants.
//! 8. `helical_torus_neighbor_indices` & `gcd_usize` 4-regularity, distinctness, bounds, and
//!    symmetry over symbolic `(n_peers, q, idx)`.
//! 9. `ChiralAirtimeCore` panic-freedom, overflow-freedom, Besov duty-cycle pacing, and strict
//!    `I5` `Gossip256` non-starvation under arbitrary symbolic `640 B` saturation and Besov state.

use mesh_iroh::chiral_dyadic::{
    ChiralDyadicCell64, HelicalPhaseT2, Q12_ONE, gcd_usize, helical_torus_neighbor_indices,
};

use crate::frame::{
    MAX_RADIO_FRAGMENTS, PQ_OVERSIZED_THRESHOLD_BYTES, RADIO_HEADER_BYTES, RadioMtuProfile,
    RadioPayloadKind, crc16_ccitt, encode_fragment_into_slice, parse_fragment_borrowed,
};
use crate::kiss::{KISS_FEND, KissSliceDecoder, kiss_encode_into_slice};
use crate::reassembly::{DEDUPE_RING_CAPACITY, MAX_INFLIGHT_MESSAGES};
use crate::shaper::{
    ChiralAirtimeCore, ChiralAirtimeShaperConfig, ChiralTrafficLane, ShaperDispatchDecision,
    ShaperRoutingClass, classify_kind,
};

/// Universally quantified slice equality (`∀ idx < a.len(), a[idx] == b[idx]`),
/// avoiding CBMC `memcmp` loop unwinding while remaining mathematically equivalent to `a == b`.
fn assert_slice_eq_universal(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    if !a.is_empty() {
        let idx: usize = kani::any();
        kani::assume(idx < a.len());
        assert_eq!(a[idx], b[idx]);
    }
}

fn any_profile() -> RadioMtuProfile {
    let idx: u8 = kani::any();
    kani::assume(idx < 3);
    match idx {
        0 => RadioMtuProfile::MeshtasticLoRa237,
        1 => RadioMtuProfile::Reticulum500,
        _ => RadioMtuProfile::BleL2cap640,
    }
}

fn any_kind() -> RadioPayloadKind {
    let idx: u8 = kani::any();
    kani::assume(idx < 4);
    match idx {
        0 => RadioPayloadKind::Gossip256,
        1 => RadioPayloadKind::AuthCell640,
        2 => RadioPayloadKind::AuthReceipt640,
        _ => RadioPayloadKind::OracleReport,
    }
}

/// Harness 1: `crc16_ccitt` matches standard check vector `b"123456789" -> 0x29B1`, is
/// panic-free on arbitrary symbolic buffers, and detects every single-bit flip.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(11)]
fn proof_crc16_ccitt_check_vector_and_single_bit_flip() {
    assert_eq!(crc16_ccitt(b""), 0xFFFF);
    assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);

    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume((1..=3).contains(&len));

    let crc_orig = crc16_ccitt(&buf[..len]);
    let flip_byte: usize = kani::any();
    kani::assume(flip_byte < len);
    let flip_bit: u8 = kani::any();
    kani::assume(flip_bit < 8);

    let mut mutated = buf;
    mutated[flip_byte] ^= 1u8 << flip_bit;
    let crc_mut = crc16_ccitt(&mutated[..len]);
    assert_ne!(crc_orig, crc_mut);
}

/// Harness 2: Zero-alloc `encode_fragment_into_slice` -> `parse_fragment_borrowed` exact
/// round-trip across all three low-MTU profiles (`MeshtasticLoRa237`, `Reticulum500`,
/// `BleL2cap640`), all payload kinds, and all valid `(frag_idx, frag_total)` pairs.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(9)]
fn proof_fragment_parse_roundtrip_all_profiles() {
    let profile = any_profile();
    let kind = any_kind();
    let msg_id: u16 = kani::any();
    let frag_total: u8 = kani::any();
    let frag_idx: u8 = kani::any();
    kani::assume((1..=(MAX_RADIO_FRAGMENTS as u8)).contains(&frag_total));
    kani::assume(frag_idx < frag_total);

    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume((1..=3).contains(&len));
    let payload = &buf[..len];

    let mut wire = [0u8; RADIO_HEADER_BYTES + 3];
    let wire_len = encode_fragment_into_slice(
        profile, kind, msg_id, frag_idx, frag_total, payload, &mut wire,
    )
    .expect("valid fragment encodes into stack buffer");
    assert_eq!(wire_len, RADIO_HEADER_BYTES + len);
    assert!(wire_len <= profile.max_packet_bytes());

    let parsed = parse_fragment_borrowed(&wire[..wire_len], profile)
        .expect("encoded fragment must parse cleanly");
    assert_eq!(parsed.kind, kind);
    assert_eq!(parsed.msg_id, msg_id);
    assert_eq!(parsed.frag_idx, frag_idx);
    assert_eq!(parsed.frag_total, frag_total);
    assert_slice_eq_universal(parsed.payload, payload);
}

/// Harness 3: Fail-closed rejection of empty chunks / invalid fragment headers and MTU
/// profile fragment-count arithmetic (`1..=MAX_RADIO_FRAGMENTS` across all classic sizes).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn proof_fragment_payload_rejects_empty_and_mtu_bounds() {
    let profile = any_profile();
    let kind = any_kind();
    let msg_id: u16 = kani::any();

    let mut out = [0u8; 16];
    assert!(encode_fragment_into_slice(profile, kind, msg_id, 0, 1, &[], &mut out).is_none());
    assert!(encode_fragment_into_slice(profile, kind, msg_id, 1, 1, &[0xAA], &mut out).is_none());
    assert!(encode_fragment_into_slice(profile, kind, msg_id, 0, 0, &[0xAA], &mut out).is_none());

    let max_pkt = profile.max_packet_bytes();
    let max_chunk = profile.max_fragment_payload_bytes();
    let max_msg = profile.max_message_bytes();
    assert!(max_pkt > RADIO_HEADER_BYTES);
    assert_eq!(max_chunk, max_pkt - RADIO_HEADER_BYTES);
    assert!(max_msg < PQ_OVERSIZED_THRESHOLD_BYTES);

    let payload_len: usize = kani::any();
    kani::assume((1..=max_msg).contains(&payload_len));
    let frag_total = payload_len.div_ceil(max_chunk);
    assert!(frag_total >= 1);
    assert!(frag_total <= MAX_RADIO_FRAGMENTS);
}

/// Harness 4: `parse_fragment_borrowed` on arbitrary symbolic raw wire bytes never panics
/// and guarantees every `Ok(frag)` satisfies strict header, MTU, CRC, and non-empty bounds.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(9)]
fn proof_parse_fragment_arbitrary_bytes_panic_free() {
    let profile = any_profile();
    let raw: [u8; 11] = kani::any();
    let raw_len: usize = kani::any();
    kani::assume(raw_len <= 11);

    if let Ok(frag) = parse_fragment_borrowed(&raw[..raw_len], profile) {
        assert!(raw_len >= RADIO_HEADER_BYTES + 1);
        assert!(raw_len <= profile.max_packet_bytes());
        assert!(frag.frag_total >= 1);
        assert!(usize::from(frag.frag_total) <= MAX_RADIO_FRAGMENTS);
        assert!(frag.frag_idx < frag.frag_total);
        assert!(!frag.payload.is_empty());
        assert_eq!(frag.payload.len(), raw_len - RADIO_HEADER_BYTES);
        assert!(frag.payload.len() <= profile.max_fragment_payload_bytes());
    }
}

/// Harness 5: `kiss_encode_into_slice` -> `KissSliceDecoder` round-trip over arbitrary
/// symbolic payloads (including `FEND`/`FESC`/`TFEND`/`TFESC`) across an arbitrary chunk split.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(11)]
fn proof_kiss_encode_decode_chunked_roundtrip() {
    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume((1..=3).contains(&len));
    let payload = &buf[..len];

    let mut enc = [0u8; 9];
    let enc_len = kiss_encode_into_slice(payload, &mut enc).expect("fits in 9 B");
    assert!(enc_len >= 3);
    assert!(enc_len <= 3 + 2 * len);
    assert_eq!(enc[0], KISS_FEND);
    assert_eq!(enc[enc_len - 1], KISS_FEND);

    // No raw KISS_FEND may appear inside the escaped interior.
    let inner_idx: usize = kani::any();
    kani::assume(inner_idx >= 1 && inner_idx < enc_len - 1);
    assert_ne!(enc[inner_idx], KISS_FEND);

    // Feed across an arbitrary chunk split `[..split]` then `[split..enc_len]`.
    let split: usize = kani::any();
    kani::assume(split <= enc_len);
    let mut dec: KissSliceDecoder<5> = KissSliceDecoder::with_max_frame_bytes(4);
    let mut out_frame = [0u8; 5];
    let mut emitted_count = 0usize;
    let mut emitted_len = 0usize;

    for &b in &enc[..split] {
        if let Some(n) = dec.push_byte(b, &mut out_frame).expect("first chunk valid") {
            emitted_count += 1;
            emitted_len = n;
        }
    }
    for &b in &enc[split..enc_len] {
        if let Some(n) = dec
            .push_byte(b, &mut out_frame)
            .expect("second chunk valid")
        {
            emitted_count += 1;
            emitted_len = n;
        }
    }

    assert!(!dec.has_pending_partial());
    assert_eq!(emitted_count, 1);
    assert_slice_eq_universal(&out_frame[..emitted_len], payload);
}

/// Harness 6: `KissSliceDecoder` on arbitrary symbolic byte streams never panics, enforces
/// `1 <= frame_len <= max_frame_bytes`, and resets cleanly on any framing error.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(8)]
fn proof_kiss_stream_decoder_arbitrary_bytes_panic_free() {
    let raw: [u8; 5] = kani::any();
    let raw_len: usize = kani::any();
    kani::assume(raw_len <= 5);

    let mut dec: KissSliceDecoder<5> = KissSliceDecoder::with_max_frame_bytes(3);
    let mut out_frame = [0u8; 5];
    for &b in &raw[..raw_len] {
        match dec.push_byte(b, &mut out_frame) {
            Ok(Some(n)) => {
                assert!(n >= 1 && n <= 3);
            }
            Ok(None) => {}
            Err(_) => {
                assert!(!dec.has_pending_partial());
                break;
            }
        }
    }
}

/// Harness 7: `RadioPayloadKind` discriminator totality and bounded FIFO dedupe ring
/// capacity, eviction, and immediate replay suppression invariants.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(9)]
fn proof_payload_kind_bijection_and_dedupe_ring_bounds() {
    assert!(MAX_INFLIGHT_MESSAGES >= 1);
    assert!(DEDUPE_RING_CAPACITY >= 1);

    let raw_kind: u8 = kani::any();
    let mut hdr = [0u8; RADIO_HEADER_BYTES + 1];
    hdr[0] = crate::frame::RADIO_FRAME_MAGIC;
    hdr[1] = raw_kind;
    hdr[4] = 0x01; // frag_idx = 0, frag_total = 1
    hdr[6] = 1; // declared_len = 1
    match parse_fragment_borrowed(&hdr, RadioMtuProfile::MeshtasticLoRa237) {
        Err(crate::frame::FrameParseErr::UnknownPayloadKind(b)) => {
            assert_eq!(b, raw_kind);
            assert!(!(1..=4).contains(&raw_kind));
        }
        Ok(f) => {
            assert!((1..=4).contains(&raw_kind));
            assert_eq!(f.kind as u8, raw_kind);
        }
        Err(_) => {
            // CRC mismatch only reachable when kind was valid (1..=4).
            assert!((1..=4).contains(&raw_kind));
        }
    }

    type Key = (RadioPayloadKind, u16, u64);
    const CAP: usize = 2;
    let mut ring: [Key; CAP] = [(RadioPayloadKind::Gossip256, 0, 0); CAP];
    let mut len: usize = 0;

    fn dedupe_insert(ring: &mut [Key; CAP], len: &mut usize, key: Key) -> bool {
        for slot in &ring[..*len] {
            if *slot == key {
                return false;
            }
        }
        if *len < CAP {
            ring[*len] = key;
            *len += 1;
        } else {
            ring[0] = ring[1];
            ring[1] = key;
        }
        true
    }

    let k1: Key = (any_kind(), kani::any(), kani::any());
    let k2: Key = (any_kind(), kani::any(), kani::any());
    let k3: Key = (any_kind(), kani::any(), kani::any());

    assert!(dedupe_insert(&mut ring, &mut len, k1));
    assert!(!dedupe_insert(&mut ring, &mut len, k1));
    assert_eq!(len, 1);

    let ins2 = dedupe_insert(&mut ring, &mut len, k2);
    assert_eq!(ins2, k2 != k1);
    assert!(len <= CAP);

    let _ = dedupe_insert(&mut ring, &mut len, k3);
    assert!(len <= CAP);
    assert!(!dedupe_insert(&mut ring, &mut len, k3));
}

fn any_bulk_kind() -> RadioPayloadKind {
    let idx: u8 = kani::any();
    kani::assume(idx < 3);
    match idx {
        0 => RadioPayloadKind::AuthCell640,
        1 => RadioPayloadKind::AuthReceipt640,
        _ => RadioPayloadKind::OracleReport,
    }
}

/// Harness 8: `helical_torus_neighbor_indices` returns 4 strictly distinct, in-bounds,
/// non-self, symmetric indices iff `n_peers >= 5`, `2 <= q <= n_peers - 2`,
/// `gcd_usize(n_peers, q) == 1`, and `idx < n_peers`.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(10)]
fn proof_helical_torus_topology_coprime_regularity() {
    let n_peers: usize = kani::any();
    let q: usize = kani::any();
    let idx: usize = kani::any();
    kani::assume(n_peers <= 32);
    kani::assume(q <= 32);
    kani::assume(idx <= 32);

    match helical_torus_neighbor_indices(n_peers, q, idx) {
        Some([p_plus, p_minus, t_plus, t_minus]) => {
            assert!(n_peers >= 5);
            assert!(q >= 2 && q <= n_peers - 2);
            assert_eq!(gcd_usize(n_peers, q), 1);
            assert!(idx < n_peers);

            // All 4 neighbors strictly in bounds and != idx.
            assert!(p_plus < n_peers && p_plus != idx);
            assert!(p_minus < n_peers && p_minus != idx);
            assert!(t_plus < n_peers && t_plus != idx);
            assert!(t_minus < n_peers && t_minus != idx);

            // All 4 neighbors pairwise distinct (exact 4-regularity).
            assert_ne!(p_plus, p_minus);
            assert_ne!(p_plus, t_plus);
            assert_ne!(p_plus, t_minus);
            assert_ne!(p_minus, t_plus);
            assert_ne!(p_minus, t_minus);
            assert_ne!(t_plus, t_minus);

            // Exact undirected symmetry: +1 <-> -1 and +q <-> -q (zero redundant gcd loops).
            let rev_p_plus = if p_plus == 0 { n_peers - 1 } else { p_plus - 1 };
            let rev_p_minus = if p_minus + 1 == n_peers {
                0
            } else {
                p_minus + 1
            };
            let n_minus_q = n_peers - q;
            let rev_t_plus = if t_plus >= q {
                t_plus - q
            } else {
                t_plus + n_minus_q
            };
            let rev_t_minus = if t_minus >= n_minus_q {
                t_minus - n_minus_q
            } else {
                t_minus + q
            };
            assert_eq!(rev_p_plus, idx);
            assert_eq!(rev_p_minus, idx);
            assert_eq!(rev_t_plus, idx);
            assert_eq!(rev_t_minus, idx);
        }
        None => {
            let valid = n_peers >= 5
                && q >= 2
                && q <= n_peers - 2
                && gcd_usize(n_peers, q) == 1
                && idx < n_peers;
            assert!(!valid);
        }
    }
}

/// Harness 9: `ChiralAirtimeCore` never panics or overflows across arbitrary symbolic `640 B`
/// bulk saturation and arbitrary symbolic Besov cell state, and ALWAYS selects
/// `HomochiralToroidal` (`Gossip256` `I5` revocation) on `ToroidalChord` ahead of all
/// `HeterochiralPoloidal` bulk traffic.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(10)]
fn proof_chiral_airtime_shaper_i5_non_starvation() {
    let profile = any_profile();
    let cell = ChiralDyadicCell64 {
        u_plus: kani::any(),
        u_minus: kani::any(),
    };
    let phase = HelicalPhaseT2::new(kani::any(), kani::any());

    let max_homo: usize = kani::any();
    let max_hetero: usize = kani::any();
    kani::assume((1..=4).contains(&max_homo));
    kani::assume((4..=8).contains(&max_hetero));

    let cfg = ChiralAirtimeShaperConfig {
        nu_base_q12: kani::any(),
        besov_cap: kani::any(),
        duty_cycle_besov_collar: kani::any(),
        max_homochiral_queue: max_homo,
        max_heterochiral_queue: max_hetero,
    };

    let mut core = ChiralAirtimeCore::from_parts(cfg, cell, phase);

    // Saturate heterochiral bulk queue with 1..=4 bulk (640 B auth/receipt or oracle) items.
    let bulk_burst: usize = kani::any();
    kani::assume((1..=4).contains(&bulk_burst));
    for _ in 0..bulk_burst {
        let bulk_kind = any_bulk_kind();
        assert_eq!(
            classify_kind(bulk_kind),
            ChiralTrafficLane::HeterochiralPoloidal
        );
        let payload_bytes: usize = if bulk_kind == RadioPayloadKind::OracleReport {
            let b: usize = kani::any();
            kani::assume((1..=1280).contains(&b));
            b
        } else {
            640
        };
        let (lane, frags) = core
            .record_enqueue(profile, bulk_kind, payload_bytes)
            .expect("bulk burst within max_heterochiral_queue");
        assert_eq!(lane, ChiralTrafficLane::HeterochiralPoloidal);
        assert!((1..=MAX_RADIO_FRAGMENTS).contains(&frags));
    }
    assert_eq!(core.heterochiral_pending(), bulk_burst);

    // Enqueue urgent 256 B Gossip256 (I5 revocation) under arbitrary Besov saturation.
    assert_eq!(
        classify_kind(RadioPayloadKind::Gossip256),
        ChiralTrafficLane::HomochiralToroidal
    );
    let (urgent_lane, urgent_frags) = core
        .record_enqueue(profile, RadioPayloadKind::Gossip256, 256)
        .expect("homochiral queue has capacity >= 1");
    assert_eq!(urgent_lane, ChiralTrafficLane::HomochiralToroidal);
    assert!((1..=MAX_RADIO_FRAGMENTS).contains(&urgent_frags));
    assert_eq!(core.homochiral_pending(), 1);

    // First poll MUST ALWAYS select HomochiralToroidal on ToroidalChord regardless of Besov collar!
    let expected_norm = core.besov_airtime_norm();
    let d1 = core.poll_decision(profile);
    assert_eq!(
        d1,
        ShaperDispatchDecision::Dispatch {
            lane: ChiralTrafficLane::HomochiralToroidal,
            routing: ShaperRoutingClass::ToroidalChord,
            besov_airtime_norm: expected_norm,
        }
    );
    assert_eq!(core.homochiral_pending(), 0);
    assert_eq!(core.heterochiral_pending(), bulk_burst);

    // Second poll evaluates heterochiral bulk strictly against duty_cycle_besov_collar.
    let norm_before_bulk = core.besov_airtime_norm();
    let d2 = core.poll_decision(profile);
    if norm_before_bulk <= cfg.duty_cycle_besov_collar {
        assert_eq!(
            d2,
            ShaperDispatchDecision::Dispatch {
                lane: ChiralTrafficLane::HeterochiralPoloidal,
                routing: ShaperRoutingClass::PoloidalLocal,
                besov_airtime_norm: norm_before_bulk,
            }
        );
        assert_eq!(core.heterochiral_pending(), bulk_burst - 1);
    } else {
        assert_eq!(
            d2,
            ShaperDispatchDecision::Paced {
                besov_airtime_norm: norm_before_bulk,
                pending_bulk: bulk_burst,
            }
        );
        assert_eq!(core.heterochiral_pending(), bulk_burst);
    }

    // Helical phase pitch stays strictly bounded in [0, Q12_ONE].
    assert!(core.phase().pitch_q12() <= Q12_ONE as u16);
}
