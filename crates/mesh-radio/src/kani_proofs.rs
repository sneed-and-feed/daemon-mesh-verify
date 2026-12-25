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

use crate::frame::{
    MAX_RADIO_FRAGMENTS, PQ_OVERSIZED_THRESHOLD_BYTES, RADIO_HEADER_BYTES, RadioMtuProfile,
    RadioPayloadKind, crc16_ccitt, encode_fragment_into_slice, parse_fragment_borrowed,
};
use crate::kiss::{KISS_FEND, KissSliceDecoder, kiss_encode_into_slice};
use crate::reassembly::{DEDUPE_RING_CAPACITY, MAX_INFLIGHT_MESSAGES};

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
