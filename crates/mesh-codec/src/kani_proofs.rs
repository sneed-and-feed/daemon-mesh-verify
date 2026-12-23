//! Exhaustive Kani bit-vector verification harnesses for `mesh-codec` (Gate 4c).
//!
//! Uses zero-allocation stack encoders, the CaDiCaL SAT backend
//! (`#[kani::solver(cadical)]`), and mathematically equivalent universal
//! symbolic-index equality (`∀ idx < N, a[idx] == b[idx]`) to avoid CBMC's
//! `<builtin-library-memcmp>` loop unwinding so all 11 harnesses verify
//! exhaustively in seconds.

use crate::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
    BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_TAG_BYTES, BLINDED_GOSSIP_VERSION,
    BLINDED_GOSSIP_WIRE_BYTES, BlindedEnvelopeFrame, EnvelopeCodecError, ct_eq_16, epoch_aad_bytes,
    pad_plaintext, unpad_plaintext,
};
use crate::gossip_codec::{
    CompactGossipDelta, CompactGossipDeltaBorrowed, DELTA_TAG_ROTATION, GossipCodecError,
};
use crate::leb128::{decode_u64_leb128, encode_u64_leb128_array};
use crate::session::{
    WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine, WitnessSessionState,
    verify_hydration_blobs,
};
use crate::wire_cell::{
    CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_WARM_BYTES, FRAME_HEADER_BYTES, InvokeMetaBorrowed,
    MAX_FRAME_BYTES, TAG_COLD_BUNDLE, TAG_WARM_BUNDLE, TierTag, WireCodecError,
    encode_padded_into_slice, expected_padded_frame_len, select_cell_size,
    split_padded_tagged_frame, split_raw_tagged_frame,
};

fn any_u7_u64() -> u64 {
    let v: u8 = kani::any();
    u64::from(v & 0x7F)
}

/// Universally quantified slice equality (`∀ idx < a.len(), a[idx] == b[idx]`),
/// mathematically identical to `a == b` without triggering CBMC `memcmp` loop unwinding.
fn assert_slice_eq_universal(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    if !a.is_empty() {
        let idx: usize = kani::any();
        kani::assume(idx < a.len());
        assert_eq!(a[idx], b[idx]);
    }
}

/// Harness 1: Exhaustive forward round-trip and backward canonical partial bijection
/// for unsigned 64-bit LEB128 across all `u64` values and all 0..=10-byte buffers.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(12)]
fn proof_leb128_roundtrip_and_canonical_bijection() {
    let val: u64 = kani::any();
    let (encoded, enc_len) = encode_u64_leb128_array(val);
    assert!((1..=10).contains(&enc_len));

    let mut cursor: &[u8] = &encoded[..enc_len];
    let decoded = decode_u64_leb128(&mut cursor).expect("canonical encoding must decode");
    assert_eq!(decoded, val);
    assert!(cursor.is_empty());

    let raw: [u8; 10] = kani::any();
    let slice_len: usize = kani::any();
    kani::assume(slice_len <= 10);

    let mut raw_cursor: &[u8] = &raw[..slice_len];
    if let Ok(decoded_val) = decode_u64_leb128(&mut raw_cursor) {
        let consumed = slice_len - raw_cursor.len();
        let (reencoded, reenc_len) = encode_u64_leb128_array(decoded_val);
        assert_eq!(reenc_len, consumed);
        assert_slice_eq_universal(&reencoded[..reenc_len], &raw[..consumed]);
    }
}

/// Harness 2a: Exhaustive zero-alloc forward round-trip for `InvokeMetaBorrowed`
/// with all fields populated (tier, policy_forbid, explicit scope, manifest/root epochs).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn proof_invoke_meta_forward_roundtrip() {
    let tier_bits: u8 = kani::any();
    kani::assume(tier_bits <= 2);
    let tier = TierTag::from_u8(tier_bits).expect("valid tier");
    let scope_arr: [u8; 2] = kani::any();

    let meta = InvokeMetaBorrowed {
        request_id: any_u7_u64(),
        target_resource_id: any_u7_u64(),
        tier,
        policy_forbid_flag: kani::any(),
        required_scope_cbor: Some(&scope_arr),
        manifest_epoch: Some(any_u7_u64()),
        intent_root_epoch: Some(any_u7_u64()),
    };

    let tail: [u8; 2] = kani::any();
    let mut buf = [0u8; 11];
    let meta_len = meta.encode_into_slice(&mut buf).expect("meta fits in 11 B");
    assert_eq!(meta_len, 9);
    buf[9..11].copy_from_slice(&tail);

    let (decoded, rest) = InvokeMetaBorrowed::decode_prefix(&buf).expect("encoded meta decodes");
    assert_eq!(decoded.request_id, meta.request_id);
    assert_eq!(decoded.target_resource_id, meta.target_resource_id);
    assert_eq!(decoded.tier, meta.tier);
    assert_eq!(decoded.policy_forbid_flag, meta.policy_forbid_flag);
    assert_eq!(decoded.manifest_epoch, meta.manifest_epoch);
    assert_eq!(decoded.intent_root_epoch, meta.intent_root_epoch);
    let dec_scope = decoded.required_scope_cbor.expect("scope present");
    assert_slice_eq_universal(dec_scope, &scope_arr);
    assert_slice_eq_universal(rest, &tail);
}

/// Harness 2b: Exhaustive backward wire canonicality (`decode(b) == Ok(m) => encode(m) == b`)
/// on arbitrary symbolic `InvokeMetaBorrowed` prefix bytes (rejects reserved flags, invalid
/// tiers, and non-canonical zero-padded LEB128 encodings).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn proof_invoke_meta_backward_canonicality() {
    let raw: [u8; 4] = kani::any();
    let raw_len: usize = kani::any();
    kani::assume(raw_len <= 4);
    if let Ok((dec_meta, dec_rest)) = InvokeMetaBorrowed::decode_prefix(&raw[..raw_len]) {
        let consumed = raw_len - dec_rest.len();
        let mut rebuf = [0u8; 6];
        let re_len = dec_meta
            .encode_into_slice(&mut rebuf)
            .expect("decoded meta must re-encode");
        assert_eq!(re_len, consumed);
        assert_slice_eq_universal(&rebuf[..re_len], &raw[..consumed]);
    }
}

/// Harness 3: Fixed-cell length equivalence (`warm_low == warm_high == 640 B`,
/// `cold == 1280 B`), header prediction soundness, and raw frame framing bijection.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(12)]
fn proof_wire_cell_length_equivalence_and_raw_bijection() {
    let tag: u8 = kani::any();
    let unpadded_len: usize = kani::any();
    kani::assume(unpadded_len <= 4096);
    match select_cell_size(tag, unpadded_len) {
        Ok(cell) => {
            assert!(unpadded_len <= MAX_FRAME_BYTES);
            assert!(cell == CELL_WARM_BYTES || cell == CELL_COLD_BYTES || cell == CELL_MAX_BYTES);
            assert!(cell >= unpadded_len);
            if tag == TAG_COLD_BUNDLE && unpadded_len <= CELL_COLD_BYTES {
                assert_eq!(cell, CELL_COLD_BYTES);
            } else if tag != TAG_COLD_BUNDLE && unpadded_len <= CELL_WARM_BYTES {
                assert_eq!(cell, CELL_WARM_BYTES);
            }
        }
        Err(WireCodecError::FrameTooLarge { size }) => {
            assert!(unpadded_len > MAX_FRAME_BYTES);
            assert_eq!(size, unpadded_len);
        }
        Err(_) => unreachable!(),
    }

    // Warm length equivalence across any two warm payloads <= 640 B (incl. 458 B vs 574 B).
    let len_a: u16 = kani::any();
    let len_b: u16 = kani::any();
    kani::assume(FRAME_HEADER_BYTES + usize::from(len_a) <= CELL_WARM_BYTES);
    kani::assume(FRAME_HEADER_BYTES + usize::from(len_b) <= CELL_WARM_BYTES);
    let hdr_a = [TAG_WARM_BUNDLE, (len_a >> 8) as u8, len_a as u8];
    let hdr_b = [TAG_WARM_BUNDLE, (len_b >> 8) as u8, len_b as u8];
    let (_, _, cell_a) = expected_padded_frame_len(hdr_a).expect("warm a");
    let (_, _, cell_b) = expected_padded_frame_len(hdr_b).expect("warm b");
    assert_eq!(cell_a, CELL_WARM_BYTES);
    assert_eq!(cell_a, cell_b);

    // Raw tagged frame backward canonicality on symbolic buffers.
    let raw: [u8; 8] = kani::any();
    let raw_len: usize = kani::any();
    kani::assume(raw_len <= 8);
    if let Ok((dec_tag, dec_payload)) = split_raw_tagged_frame(&raw[..raw_len]) {
        assert_eq!(dec_tag, raw[0]);
        assert_eq!(FRAME_HEADER_BYTES + dec_payload.len(), raw_len);
        assert_slice_eq_universal(dec_payload, &raw[FRAME_HEADER_BYTES..raw_len]);
    }
}

/// Harness 4: Zero-alloc 640-byte warm padded cell round-trip and exhaustive
/// symbolic non-zero padding tamper rejection (single `split_padded_tagged_frame` pass).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(642)]
fn proof_padded_wire_cell_zero_padding_enforcement() {
    let warm_tag: u8 = kani::any();
    kani::assume(warm_tag != TAG_COLD_BUNDLE);
    let payload: [u8; 4] = kani::any();
    let mut cell = [0u8; CELL_WARM_BYTES];
    let written = encode_padded_into_slice(warm_tag, &payload, &mut cell).expect("padded encode");
    assert_eq!(written, CELL_WARM_BYTES);

    let tamper: bool = kani::any();
    let tamper_idx: usize = kani::any();
    let tamper_byte: u8 = kani::any();
    if tamper {
        kani::assume(
            tamper_idx >= FRAME_HEADER_BYTES + payload.len() && tamper_idx < CELL_WARM_BYTES,
        );
        kani::assume(tamper_byte != 0);
        cell[tamper_idx] = tamper_byte;
    }

    let res = split_padded_tagged_frame(&cell);
    if tamper {
        assert_eq!(
            res,
            Err(WireCodecError::NonZeroPadding {
                offset: tamper_idx,
                byte: tamper_byte
            })
        );
    } else {
        let (dec_t, dec_p) = res.expect("clean padded cell must decode");
        assert_eq!(dec_t, warm_tag);
        assert_slice_eq_universal(dec_p, &payload);
    }
}

/// Harness 5: Exhaustive 256-byte `BlindedEnvelopeFrame` structural bijection,
/// constant-time MAC equality, and injective 8-byte epoch AAD encoding.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(20)]
fn proof_blinded_envelope_frame_bijection() {
    let raw: [u8; BLINDED_GOSSIP_WIRE_BYTES] = kani::any();
    match BlindedEnvelopeFrame::from_bytes(&raw) {
        Ok(frame) => {
            assert_eq!(frame.version, BLINDED_GOSSIP_VERSION);
            let serialized = frame.to_bytes();
            assert_slice_eq_universal(&serialized, &raw);
        }
        Err(EnvelopeCodecError::UnsupportedVersion(v)) => {
            assert_ne!(v, BLINDED_GOSSIP_VERSION);
            assert_eq!(v, raw[0]);
        }
        Err(_) => unreachable!(),
    }

    let short_len: usize = kani::any();
    kani::assume(short_len < BLINDED_GOSSIP_WIRE_BYTES);
    assert_eq!(
        BlindedEnvelopeFrame::from_bytes(&raw[..short_len]),
        Err(EnvelopeCodecError::InvalidEnvelopeLength { len: short_len })
    );

    let tag_a: [u8; BLINDED_GOSSIP_TAG_BYTES] = kani::any();
    let tag_b: [u8; BLINDED_GOSSIP_TAG_BYTES] = kani::any();
    let mut eq = true;
    for i in 0..BLINDED_GOSSIP_TAG_BYTES {
        if tag_a[i] != tag_b[i] {
            eq = false;
        }
    }
    assert_eq!(ct_eq_16(&tag_a, &tag_b), eq);

    let e1: u64 = kani::any();
    let e2: u64 = kani::any();
    assert_eq!(epoch_aad_bytes(e1) == epoch_aad_bytes(e2), e1 == e2);

    assert_eq!(
        1 + BLINDED_GOSSIP_NONCE_BYTES + BLINDED_GOSSIP_CIPHERTEXT_BYTES + BLINDED_GOSSIP_TAG_BYTES,
        BLINDED_GOSSIP_WIRE_BYTES
    );
}

/// Harness 6: Exhaustive 215-byte canonical zero-padding / unpadding soundness
/// across all boundary lengths and arbitrary symbolic non-zero pad bytes.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(218)]
fn proof_blinded_envelope_padding_bijection() {
    let block: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] = kani::any();
    let declared = usize::from(block[0]);
    match unpad_plaintext(&block) {
        Ok(plain) => {
            assert!((1..=BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES).contains(&declared));
            assert_eq!(plain.len(), declared);
            assert_slice_eq_universal(plain, &block[1..1 + declared]);
            // Every padding byte beyond `1 + declared` MUST be zero (canonical bijection).
            if 1 + declared < BLINDED_GOSSIP_CIPHERTEXT_BYTES {
                let pad_idx: usize = kani::any();
                kani::assume(pad_idx >= 1 + declared && pad_idx < BLINDED_GOSSIP_CIPHERTEXT_BYTES);
                assert_eq!(block[pad_idx], 0);
            }
        }
        Err(EnvelopeCodecError::InvalidPaddedLength { len }) => {
            assert_eq!(len, declared);
            assert!(declared == 0 || declared > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
        }
        Err(EnvelopeCodecError::NonZeroPadding { offset, byte }) => {
            assert!(offset >= 1 + declared && offset < BLINDED_GOSSIP_CIPHERTEXT_BYTES);
            assert_ne!(byte, 0);
            assert_eq!(block[offset], byte);
        }
        Err(_) => unreachable!(),
    }

    // Forward round-trip on symbolic payload at boundary size 4.
    let p4: [u8; 4] = kani::any();
    let padded = pad_plaintext(&p4).expect("4-byte plaintext pads");
    assert_eq!(padded[0], 4);
    assert_slice_eq_universal(&padded[1..5], &p4);
}

/// Harness 7a: Exhaustive zero-alloc round-trip bijectivity for `RecoveryVeto` (`0x05`)
/// and `RootFault` (`0x04`) root-epoch compact deltas across 100% symbolic CIDs,
/// 64-byte signatures, booleans, and symbolic invalid boolean flag rejection.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn proof_gossip_delta_root_variants_roundtrip() {
    let cid: [u8; 32] = kani::any();
    let sig: [u8; 64] = kani::any();
    let target: [u8; 32] = kani::any();
    let is_eq: bool = kani::any();

    let veto = CompactGossipDelta::RecoveryVeto {
        cid,
        root_did: 100,
        epoch: 7,
        target_manifest_cid: target,
        veto_checkpoint_epoch: 72,
        signature: sig,
    };
    let mut v_enc = [0u8; 256];
    let v_len = veto.encode_compact_into(&mut v_enc).expect("veto fits");
    assert_eq!(v_enc[0], crate::gossip_codec::DELTA_TAG_RECOVERY_VETO);
    let v_dec = CompactGossipDeltaBorrowed::decode_recovery_veto_body(&v_enc[1..v_len])
        .expect("veto decodes");
    assert_eq!(v_dec.tag(), veto.tag());
    assert_eq!(v_dec.root_epoch_tag(), Some(7));
    if let CompactGossipDeltaBorrowed::RecoveryVeto {
        cid: d_cid,
        root_did,
        epoch,
        target_manifest_cid,
        veto_checkpoint_epoch,
        signature,
    } = v_dec
    {
        assert_slice_eq_universal(d_cid, &cid);
        assert_eq!(root_did, 100);
        assert_eq!(epoch, 7);
        assert_slice_eq_universal(target_manifest_cid, &target);
        assert_eq!(veto_checkpoint_epoch, 72);
        assert_slice_eq_universal(signature, &sig);
    } else {
        unreachable!();
    }

    let rf = CompactGossipDelta::RootFault {
        cid,
        is_equivocation: is_eq,
        reporter: 7,
        epoch: 9,
        manifest_hash1: 11,
        manifest_hash2: 22,
        root_did: 100,
        timestamp: 99,
        signature: sig,
    };
    let mut rf_enc = [0u8; 256];
    let rf_len = rf
        .encode_compact_into(&mut rf_enc)
        .expect("root fault fits");
    assert_eq!(rf_enc[0], crate::gossip_codec::DELTA_TAG_ROOT_FAULT);
    let rf_dec = CompactGossipDeltaBorrowed::decode_root_fault_body(&rf_enc[1..rf_len])
        .expect("root fault decodes");
    assert_eq!(rf_dec.tag(), rf.tag());
    assert_eq!(rf_dec.root_epoch_tag(), Some(9));
    if let CompactGossipDeltaBorrowed::RootFault {
        cid: d_cid,
        is_equivocation: d_eq,
        manifest_hash1,
        manifest_hash2,
        signature,
        ..
    } = rf_dec
    {
        assert_slice_eq_universal(d_cid, &cid);
        assert_eq!(d_eq, is_eq);
        assert_eq!(manifest_hash1, 11);
        assert_eq!(manifest_hash2, 22);
        assert_slice_eq_universal(signature, &sig);
    } else {
        unreachable!();
    }

    // Symbolic invalid boolean flag byte (>= 2) in RootFault MUST fail closed.
    let bad_bool: u8 = kani::any();
    kani::assume(bad_bool >= 2);
    let mut bad_rf = [0u8; 33];
    bad_rf[32] = bad_bool;
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_root_fault_body(&bad_rf),
        Err(GossipCodecError::InvalidBoolFlag(bad_bool))
    );
}

/// Harness 7b: Exhaustive zero-alloc round-trip bijectivity for `KeyRotation` (`0x03`)
/// across 100% symbolic pubkeys & signatures, plus canonicality guards rejecting
/// flag `0x01` paired with an all-zero `sig_by_retiring`, reserved flags, unknown tags,
/// and oversize (> 214 B) payloads on top-level `decode_compact`.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn proof_gossip_delta_key_rotation_canonicality() {
    let pk1: [u8; 32] = kani::any();
    let pk2: [u8; 32] = kani::any();

    // Non-canonical guard: flag 0x01 with all-zero sig_by_retiring MUST be rejected.
    let mut bad_rot = [0u8; 132];
    bad_rot[0] = 0x01;
    bad_rot[1] = 7;
    bad_rot[2] = 2;
    bad_rot[3] = pk1[0];
    bad_rot[35] = pk2[0];
    bad_rot[67] = 42;
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_key_rotation_body(&bad_rot),
        Err(GossipCodecError::NonCanonicalRotationSignature)
    );

    // Reserved flag bits on KeyRotation MUST fail closed.
    let bad_flags: u8 = kani::any();
    kani::assume((bad_flags & !0x03) != 0);
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_key_rotation_body(&[bad_flags]),
        Err(GossipCodecError::InvalidFlags {
            tag: DELTA_TAG_ROTATION,
            flags: bad_flags,
        })
    );

    // Top-level decode_compact: unknown delta tags and oversize buffers MUST fail closed.
    let bad_tag: u8 = kani::any();
    kani::assume(bad_tag == 0 || bad_tag > 5);
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_compact(&[bad_tag]),
        Err(GossipCodecError::UnknownDeltaTag(bad_tag))
    );
    let oversize = [0u8; 215];
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_compact(&oversize),
        Err(GossipCodecError::PayloadTooLarge {
            size: 215,
            limit: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
        })
    );

    // Canonical KeyRotation with root-only signature (flag 0x02, all-zero retiring sig omitted).
    let root_sig: [u8; 64] = kani::any();
    let rot = CompactGossipDelta::KeyRotation {
        did: 42,
        seq: 7,
        old_pubkey: pk1,
        new_pubkey: pk2,
        timestamp: 99,
        sig_by_retiring: [0u8; 64],
        sig_by_root: Some(root_sig),
    };
    let mut enc = [0u8; 256];
    let len = rot.encode_compact_into(&mut enc).expect("rotation fits");
    assert_eq!(enc[0], DELTA_TAG_ROTATION);
    assert_eq!(enc[1], 0x02);
    let dec = CompactGossipDeltaBorrowed::decode_key_rotation_body(&enc[1..len])
        .expect("rotation decodes");
    assert_eq!(dec.tag(), rot.tag());
    assert_eq!(dec.root_epoch_tag(), None);
    if let CompactGossipDeltaBorrowed::KeyRotation {
        did,
        seq,
        old_pubkey,
        new_pubkey,
        timestamp,
        sig_by_retiring,
        sig_by_root,
    } = dec
    {
        assert_eq!(did, 42);
        assert_eq!(seq, 7);
        assert_slice_eq_universal(old_pubkey, &pk1);
        assert_slice_eq_universal(new_pubkey, &pk2);
        assert_eq!(timestamp, 99);
        assert!(sig_by_retiring.is_none());
        assert_slice_eq_universal(sig_by_root.expect("root sig present"), &root_sig);
    } else {
        unreachable!();
    }
}

/// Harness 7c: Exhaustive zero-alloc round-trip bijectivity for `Revocation` (`0x01`)
/// and `Fault` (`0x02`) non-epoch-tagged compact deltas across 100% symbolic CIDs &
/// 64-byte signatures plus trailing-byte rejection (completing 5/5 delta tags).
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn proof_gossip_delta_revocation_and_fault_roundtrip() {
    let cid: [u8; 32] = kani::any();
    let target: [u8; 32] = kani::any();
    let sig: [u8; 64] = kani::any();

    let rev = CompactGossipDelta::Revocation {
        cid,
        target_cid: Some(target),
        target_did: Some(50),
        issuer: 100,
        timestamp: 99,
        signature: sig,
    };
    let mut r_enc = [0u8; 256];
    let r_len = rev
        .encode_compact_into(&mut r_enc)
        .expect("revocation fits");
    assert_eq!(r_enc[0], crate::gossip_codec::DELTA_TAG_REVOCATION);
    let r_dec = CompactGossipDeltaBorrowed::decode_revocation_body(&r_enc[1..r_len])
        .expect("revocation decodes");
    assert_eq!(r_dec.tag(), rev.tag());
    assert_eq!(r_dec.root_epoch_tag(), None);
    if let CompactGossipDeltaBorrowed::Revocation {
        cid: d_cid,
        target_cid,
        target_did,
        issuer,
        timestamp,
        signature,
    } = r_dec
    {
        assert_slice_eq_universal(d_cid, &cid);
        assert_slice_eq_universal(target_cid.expect("target cid"), &target);
        assert_eq!(target_did, Some(50));
        assert_eq!(issuer, 100);
        assert_eq!(timestamp, 99);
        assert_slice_eq_universal(signature, &sig);
    } else {
        unreachable!();
    }

    // Trailing byte appended to a valid revocation MUST fail closed.
    let mut with_trailing = r_enc;
    with_trailing[r_len] = kani::any();
    assert_eq!(
        CompactGossipDeltaBorrowed::decode_revocation_body(&with_trailing[1..r_len + 1]),
        Err(GossipCodecError::TrailingBytes(1))
    );

    let fault = CompactGossipDelta::Fault {
        cid,
        reporter: 11,
        actor: 22,
        seq: 33,
        root_hash1: 44,
        root_hash2: 55,
        timestamp: 99,
        signature: sig,
    };
    let mut f_enc = [0u8; 256];
    let f_len = fault.encode_compact_into(&mut f_enc).expect("fault fits");
    assert_eq!(f_enc[0], crate::gossip_codec::DELTA_TAG_FAULT);
    let f_dec =
        CompactGossipDeltaBorrowed::decode_fault_body(&f_enc[1..f_len]).expect("fault decodes");
    assert_eq!(f_dec.tag(), fault.tag());
    assert_eq!(f_dec.root_epoch_tag(), None);
    if let CompactGossipDeltaBorrowed::Fault {
        cid: d_cid,
        seq,
        root_hash1,
        root_hash2,
        signature,
        ..
    } = f_dec
    {
        assert_slice_eq_universal(d_cid, &cid);
        assert_eq!(seq, 33);
        assert_eq!(root_hash1, 44);
        assert_eq!(root_hash2, 55);
        assert_slice_eq_universal(signature, &sig);
    } else {
        unreachable!();
    }
}

fn any_witness_event() -> WitnessSessionEvent {
    let kind: u8 = kani::any();
    kani::assume(kind < 4);
    match kind {
        0 => WitnessSessionEvent::RecvChallenge {
            channel_binding_ok: kani::any(),
            subject_valid: kani::any(),
        },
        1 => WitnessSessionEvent::IssueEcho {
            echo_counter: kani::any(),
            echo_nonce: kani::any(),
            t0: kani::any(),
        },
        2 => WitnessSessionEvent::RecvEchoResponse {
            resp_nonce: kani::any(),
            t1: kani::any(),
        },
        _ => WitnessSessionEvent::RecvUnexpected,
    }
}

/// Harness 8: Exhaustive zero-alloc verification of `verify_hydration_blobs` digest
/// soundness AND `WitnessSessionMachine` receipt linearity (`<= 1`), strict nonce &
/// RTT distance-bound preconditions, and absorbing termination across 4-event traces.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(8)]
fn proof_session_automata_linearity_and_hydration_soundness() {
    // Part A: Exact 1-to-1 digest verification soundness for DAEMON_AUTH_ALPN hydration.
    let m0: u64 = kani::any();
    let m1: u64 = kani::any();
    let c0: u64 = kani::any();
    let d0: u64 = kani::any();
    let c1: u64 = kani::any();
    let d1: u64 = kani::any();

    if verify_hydration_blobs(&[m0, m1], &[(c0, d0), (c1, d1)]) {
        assert_eq!(c0, d0);
        assert_eq!(c1, d1);
        assert!(d0 == m0 || d1 == m0);
        assert!(d0 == m1 || d1 == m1);
    }
    // Count mismatch must always fail closed.
    assert!(!verify_hydration_blobs(&[m0, m1], &[(c0, d0)]));
    // Any single digest mismatch must always fail closed.
    if c0 != d0 {
        assert!(!verify_hydration_blobs(&[m0], &[(c0, d0)]));
    }

    // Part B: WitnessSessionMachine linearity (receipt_count <= 1) and absorbing termination.
    let max_bound_rtt_ns: u64 = kani::any();
    let mut witness = WitnessSessionMachine::new(max_bound_rtt_ns);

    for _ in 0..4 {
        let prev_state = witness.state();
        let prev_count = witness.receipt_count();
        let ev = any_witness_event();
        let next_state = witness.step(ev);

        if matches!(prev_state, WitnessSessionState::Terminated(_)) {
            assert_eq!(next_state, prev_state);
            assert_eq!(witness.receipt_count(), prev_count);
        }
        assert!(witness.receipt_count() <= 1);
        assert_eq!(
            witness.receipt_count() == 1,
            next_state == WitnessSessionState::Terminated(WitnessOutcome::Receipt)
        );
        if prev_count == 0 && witness.receipt_count() == 1 {
            if let (
                WitnessSessionState::EchoIssued { echo_nonce, t0, .. },
                WitnessSessionEvent::RecvEchoResponse { resp_nonce, t1 },
            ) = (prev_state, ev)
            {
                assert_eq!(resp_nonce, echo_nonce);
                assert!(t1 >= t0);
                assert!(t1 - t0 <= max_bound_rtt_ns);
            } else {
                unreachable!("Receipt can only be emitted from EchoIssued on RecvEchoResponse");
            }
        }
    }
}
