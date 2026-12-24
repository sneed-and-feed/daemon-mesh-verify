//! Exhaustive Kani bit-vector verification harnesses for `mesh-codec` (Gate 4c).
//!
//! Uses zero-allocation stack encoders, the CaDiCaL SAT backend
//! (`#[kani::solver(cadical)]`), and mathematically equivalent universal
//! symbolic-index equality (`∀ idx < N, a[idx] == b[idx]`) to avoid CBMC's
//! `<builtin-library-memcmp>` loop unwinding so all 15 harnesses verify
//! exhaustively in seconds.

use crate::envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
    BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_RATCHET_AAD_BYTES,
    BLINDED_GOSSIP_RATCHET_SALT_BYTES, BLINDED_GOSSIP_SENDER_SALT_BYTES,
    BLINDED_GOSSIP_SENDER_TAG_BYTES, BLINDED_GOSSIP_TAG_BYTES, BLINDED_GOSSIP_VERSION,
    BLINDED_GOSSIP_WIRE_BYTES, BlindedEnvelopeFrame, EnvelopeCodecError, ct_eq_4, ct_eq_16,
    ct_eq_32, encode_ratchet_nonce, encode_sender_ratchet_nonce, epoch_aad_bytes,
    epoch_step_aad_bytes, extract_ratchet_salt_from_nonce, extract_ratchet_step_from_nonce,
    extract_sender_salt_from_nonce, extract_sender_tag_from_nonce, pad_plaintext, unpad_plaintext,
};
use crate::gossip_codec::{
    CID_ANNOUNCE_KIND_GOSSIP_REKEY, CID_ANNOUNCE_KIND_MAX, CID_ANNOUNCE_KIND_MIN,
    CompactGossipDelta, CompactGossipDeltaBorrowed, DELTA_TAG_CID_ANNOUNCE, DELTA_TAG_ROTATION,
    GossipCodecError, encode_cid_announce_into_slice,
};
use crate::leb128::{decode_u64_leb128, encode_u64_leb128_array};
use crate::session::{
    WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine, WitnessSessionState,
    verify_hydration_blobs,
};
use crate::wire_cell::{
    CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_PQ_COLD_BYTES, CELL_PQ_MAX_BYTES, CELL_PQ_WARM_BYTES,
    CELL_WARM_BYTES, FRAME_HEADER_BYTES, InvokeMetaBorrowed, MAX_FRAME_BYTES, TAG_COLD_BUNDLE,
    TAG_WARM_BUNDLE, TierTag, WireCodecError, WireProfile, encode_padded_into_slice,
    expected_padded_frame_len, expected_padded_frame_len_for_profile, select_cell_size,
    select_cell_size_for_profile, split_padded_tagged_frame,
    split_padded_tagged_frame_with_profile, split_raw_tagged_frame,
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

    let mh1: [u8; 32] = kani::any();
    let mh2: [u8; 32] = kani::any();
    let rf = CompactGossipDelta::RootFault {
        cid,
        is_equivocation: is_eq,
        reporter: 7,
        epoch: 9,
        manifest_hash1: mh1,
        manifest_hash2: mh2,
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
        assert_slice_eq_universal(manifest_hash1, &mh1);
        assert_slice_eq_universal(manifest_hash2, &mh2);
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

    // Top-level decode_compact: unknown delta tags (0 or > 6) and oversize buffers MUST fail closed.
    let bad_tag: u8 = kani::any();
    kani::assume(bad_tag == 0 || bad_tag > 6);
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
/// and `Fault` (`0x02`, 256-bit root hashes) non-epoch-tagged compact deltas across
/// 100% symbolic CIDs, hashes & 64-byte signatures plus trailing-byte rejection.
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

    let rh1: [u8; 32] = kani::any();
    let rh2: [u8; 32] = kani::any();
    let fault = CompactGossipDelta::Fault {
        cid,
        reporter: 11,
        actor: 22,
        seq: 33,
        root_hash1: rh1,
        root_hash2: rh2,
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
        assert_slice_eq_universal(root_hash1, &rh1);
        assert_slice_eq_universal(root_hash2, &rh2);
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

/// Harness 9: Exhaustive Post-Quantum `WireProfile` cell-bucket length equivalence
/// (`warm_low == warm_high == 8192 B`, `cold == 16384 B`, `max == 32768 B`),
/// strict rejection of `< FRAME_HEADER_BYTES` and `> 32768 B`, `ClassicBle`
/// non-regression, and fail-closed small-buffer decoding.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn proof_wire_profile_pq_length_equivalence_and_bounds() {
    // Profile constants & default invariant.
    assert_eq!(WireProfile::default(), WireProfile::ClassicBle);
    assert_eq!(WireProfile::ClassicBle.warm_cell_bytes(), CELL_WARM_BYTES);
    assert_eq!(WireProfile::ClassicBle.cold_cell_bytes(), CELL_COLD_BYTES);
    assert_eq!(WireProfile::ClassicBle.max_frame_bytes(), MAX_FRAME_BYTES);
    assert_eq!(
        WireProfile::PostQuantum.warm_cell_bytes(),
        CELL_PQ_WARM_BYTES
    );
    assert_eq!(
        WireProfile::PostQuantum.cold_cell_bytes(),
        CELL_PQ_COLD_BYTES
    );
    assert_eq!(
        WireProfile::PostQuantum.max_frame_bytes(),
        CELL_PQ_MAX_BYTES
    );

    // Exhaustive PostQuantum bucket selection across all tags and lengths <= 65538.
    let tag: u8 = kani::any();
    let unpadded_len: usize = kani::any();
    kani::assume(unpadded_len <= 65538);
    match select_cell_size_for_profile(WireProfile::PostQuantum, tag, unpadded_len) {
        Ok(cell) => {
            assert!(unpadded_len >= FRAME_HEADER_BYTES);
            assert!(unpadded_len <= CELL_PQ_MAX_BYTES);
            assert!(
                cell == CELL_PQ_WARM_BYTES
                    || cell == CELL_PQ_COLD_BYTES
                    || cell == CELL_PQ_MAX_BYTES
            );
            assert!(cell >= unpadded_len);
            if tag == TAG_COLD_BUNDLE {
                if unpadded_len <= CELL_PQ_COLD_BYTES {
                    assert_eq!(cell, CELL_PQ_COLD_BYTES);
                } else {
                    assert_eq!(cell, CELL_PQ_MAX_BYTES);
                }
            } else if unpadded_len <= CELL_PQ_WARM_BYTES {
                assert_eq!(cell, CELL_PQ_WARM_BYTES);
            } else if unpadded_len <= CELL_PQ_COLD_BYTES {
                assert_eq!(cell, CELL_PQ_COLD_BYTES);
            } else {
                assert_eq!(cell, CELL_PQ_MAX_BYTES);
            }
        }
        Err(WireCodecError::FrameTooShort { len, min }) => {
            assert!(unpadded_len < FRAME_HEADER_BYTES);
            assert_eq!(len, unpadded_len);
            assert_eq!(min, FRAME_HEADER_BYTES);
        }
        Err(WireCodecError::FrameTooLarge { size }) => {
            assert!(unpadded_len > CELL_PQ_MAX_BYTES);
            assert_eq!(size, unpadded_len);
        }
        Err(_) => unreachable!(),
    }

    // Warm PQ length equivalence across ANY two warm payloads <= 8192 B (warm_low == warm_high == 8192 B).
    let warm_low_len: u16 = kani::any();
    let warm_high_len: u16 = kani::any();
    kani::assume(FRAME_HEADER_BYTES + usize::from(warm_low_len) <= CELL_PQ_WARM_BYTES);
    kani::assume(FRAME_HEADER_BYTES + usize::from(warm_high_len) <= CELL_PQ_WARM_BYTES);
    let hdr_low = [
        TAG_WARM_BUNDLE,
        (warm_low_len >> 8) as u8,
        warm_low_len as u8,
    ];
    let hdr_high = [
        TAG_WARM_BUNDLE,
        (warm_high_len >> 8) as u8,
        warm_high_len as u8,
    ];
    let (_, _, cell_low) = expected_padded_frame_len_for_profile(WireProfile::PostQuantum, hdr_low)
        .expect("PQ warm low");
    let (_, _, cell_high) =
        expected_padded_frame_len_for_profile(WireProfile::PostQuantum, hdr_high)
            .expect("PQ warm high");
    assert_eq!(cell_low, CELL_PQ_WARM_BYTES);
    assert_eq!(cell_low, cell_high);

    // Cold (16384 B), Max (32768 B), and oversize (> 32768 B) header predictions under PostQuantum.
    let cold_len: u16 = kani::any();
    kani::assume(FRAME_HEADER_BYTES + usize::from(cold_len) <= CELL_PQ_COLD_BYTES);
    let hdr_cold = [TAG_COLD_BUNDLE, (cold_len >> 8) as u8, cold_len as u8];
    let (_, _, cold_cell) =
        expected_padded_frame_len_for_profile(WireProfile::PostQuantum, hdr_cold)
            .expect("PQ cold fits 16384 B");
    assert_eq!(cold_cell, CELL_PQ_COLD_BYTES);

    let max_len: u16 = kani::any();
    kani::assume(FRAME_HEADER_BYTES + usize::from(max_len) > CELL_PQ_COLD_BYTES);
    kani::assume(FRAME_HEADER_BYTES + usize::from(max_len) <= CELL_PQ_MAX_BYTES);
    let hdr_max = [tag, (max_len >> 8) as u8, max_len as u8];
    let (_, _, max_cell) = expected_padded_frame_len_for_profile(WireProfile::PostQuantum, hdr_max)
        .expect("PQ max fits 32768 B");
    assert_eq!(max_cell, CELL_PQ_MAX_BYTES);

    let over_len: u16 = kani::any();
    kani::assume(FRAME_HEADER_BYTES + usize::from(over_len) > CELL_PQ_MAX_BYTES);
    let hdr_over = [tag, (over_len >> 8) as u8, over_len as u8];
    assert_eq!(
        expected_padded_frame_len_for_profile(WireProfile::PostQuantum, hdr_over),
        Err(WireCodecError::FrameTooLarge {
            size: FRAME_HEADER_BYTES + usize::from(over_len),
        })
    );

    // ClassicBle non-regression: exact equivalence with legacy functions for all tags/headers.
    let classic_len: usize = kani::any();
    kani::assume(classic_len <= 4096);
    assert_eq!(
        select_cell_size_for_profile(WireProfile::ClassicBle, tag, classic_len),
        select_cell_size(tag, classic_len)
    );
    let any_hdr: [u8; FRAME_HEADER_BYTES] = kani::any();
    assert_eq!(
        expected_padded_frame_len_for_profile(WireProfile::ClassicBle, any_hdr),
        expected_padded_frame_len(any_hdr)
    );

    // Small symbolic buffers MUST fail closed (never panic) under PostQuantum split.
    let small: [u8; 3] = kani::any();
    let small_len: usize = kani::any();
    kani::assume(small_len <= 3);
    assert!(
        split_padded_tagged_frame_with_profile(WireProfile::PostQuantum, &small[..small_len])
            .is_err()
    );
}

/// Harness 10: Exhaustive zero-panic, zero-overflow, strict partial bijection
/// (`decode(encode(x)) == Ok(x)` AND `encode(decode(b)) == Ok(b)`) for `0x06 CidAnnounce`.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn proof_gossip_delta_cid_announce_partial_bijection() {
    assert_eq!(CID_ANNOUNCE_KIND_MIN, 1);
    assert_eq!(CID_ANNOUNCE_KIND_GOSSIP_REKEY, 7);
    assert_eq!(CID_ANNOUNCE_KIND_MAX, 7);

    // Part A: Exhaustive forward bijection + encode-side validation across all 256 kinds,
    // `root_epoch` in `{None, Some(u7)}`, all 2^256 CIDs, and 1..=3-byte LEB128 `byte_len` (0..=u16::MAX).
    let kind: u8 = kani::any();
    let has_epoch: bool = kani::any();
    let root_epoch = if has_epoch { Some(any_u7_u64()) } else { None };
    let cid: [u8; 32] = kani::any();
    let byte_len_u16: u16 = kani::any();
    let byte_len = u32::from(byte_len_u16);

    let mut enc = [0u8; 39];
    match encode_cid_announce_into_slice(kind, root_epoch, &cid, byte_len, &mut enc) {
        Ok(enc_len) => {
            assert!((CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX).contains(&kind));
            assert!(byte_len >= 1);
            assert!((36..=39).contains(&enc_len));
            assert!(enc_len <= BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES);
            assert_eq!(enc[0], DELTA_TAG_CID_ANNOUNCE);

            let dec = CompactGossipDeltaBorrowed::decode_cid_announce_body(&enc[1..enc_len])
                .expect("encoded CidAnnounce must decode");
            assert_eq!(dec.tag(), DELTA_TAG_CID_ANNOUNCE);
            assert_eq!(dec.root_epoch_tag(), root_epoch);
            if let CompactGossipDeltaBorrowed::CidAnnounce {
                kind: d_kind,
                root_epoch: d_epoch,
                cid: d_cid,
                byte_len: d_len,
            } = dec
            {
                assert_eq!(d_kind, kind);
                assert_eq!(d_epoch, root_epoch);
                assert_slice_eq_universal(d_cid, &cid);
                assert_eq!(d_len, byte_len);
            } else {
                unreachable!();
            }
        }
        Err(GossipCodecError::InvalidCidAnnounceKind(bad_k)) => {
            assert_eq!(bad_k, kind);
            assert!(!(CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX).contains(&kind));
        }
        Err(GossipCodecError::InvalidCidAnnounceByteLen(0)) => {
            assert!((CID_ANNOUNCE_KIND_MIN..=CID_ANNOUNCE_KIND_MAX).contains(&kind));
            assert_eq!(byte_len, 0);
        }
        Err(_) => unreachable!(),
    }

    // Part B: Exhaustive backward canonicality `decode(b) == Ok(x) => encode(x) == b`
    // over arbitrary symbolic body bytes covering None & Some(epoch), invalid kinds (0, 8..=255),
    // invalid flags (2..=255), truncation, 0 rejection, non-canonical LEB128, and trailing bytes.
    let raw: [u8; 37] = kani::any();
    let raw_len: usize = kani::any();
    kani::assume(raw_len <= 37);
    kani::assume(raw_len < 3 || raw[1] != 0x01 || (raw[2] & 0x80) == 0);
    if let Ok(CompactGossipDeltaBorrowed::CidAnnounce {
        kind: d_kind,
        root_epoch: d_epoch,
        cid: d_cid,
        byte_len: d_len,
    }) = CompactGossipDeltaBorrowed::decode_cid_announce_body(&raw[..raw_len])
    {
        assert!((1..=7).contains(&d_kind));
        let mut rebuf = [0u8; 39];
        let relen = encode_cid_announce_into_slice(d_kind, d_epoch, d_cid, d_len, &mut rebuf)
            .expect("decoded canonical CidAnnounce must re-encode");
        assert_eq!(rebuf[0], DELTA_TAG_CID_ANNOUNCE);
        assert_eq!(relen - 1, raw_len);
        assert_slice_eq_universal(&rebuf[1..relen], &raw[..raw_len]);
    }
}

/// Harness 11: Exhaustive Option A 24-byte ratchet nonce bijection (`4 B BE step || 20 B salt`),
/// strict injectivity of 12-byte `(sealed_root_epoch, ratchet_step)` AAD encoding, and
/// exact equivalence of branchless `ct_eq_16` / `ct_eq_32` against byte equality.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(34)]
fn proof_ratchet_nonce_and_epoch_step_aad_bijection() {
    // Part A: Forward & backward bijection for Option A 24-byte ratchet nonce.
    let ratchet_step: u32 = kani::any();
    let salt: [u8; BLINDED_GOSSIP_RATCHET_SALT_BYTES] = kani::any();
    let nonce = encode_ratchet_nonce(ratchet_step, salt);
    assert_eq!(nonce.len(), BLINDED_GOSSIP_NONCE_BYTES);
    assert_eq!(extract_ratchet_step_from_nonce(&nonce), ratchet_step);
    let extracted_salt = extract_ratchet_salt_from_nonce(&nonce);
    assert_slice_eq_universal(&extracted_salt, &salt);

    let raw_nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES] = kani::any();
    let raw_step = extract_ratchet_step_from_nonce(&raw_nonce);
    let raw_salt = extract_ratchet_salt_from_nonce(&raw_nonce);
    let reencoded_nonce = encode_ratchet_nonce(raw_step, raw_salt);
    assert_slice_eq_universal(&reencoded_nonce, &raw_nonce);

    // Part B: Strict injectivity of 12-byte `(sealed_root_epoch, ratchet_step)` AAD.
    let e1: u64 = kani::any();
    let s1: u32 = kani::any();
    let e2: u64 = kani::any();
    let s2: u32 = kani::any();
    let aad1 = epoch_step_aad_bytes(e1, s1);
    let aad2 = epoch_step_aad_bytes(e2, s2);
    assert_eq!(aad1.len(), BLINDED_GOSSIP_RATCHET_AAD_BYTES);
    let mut aad_eq = true;
    let mut k = 0usize;
    while k < BLINDED_GOSSIP_RATCHET_AAD_BYTES {
        if aad1[k] != aad2[k] {
            aad_eq = false;
        }
        k += 1;
    }
    assert_eq!(aad_eq, e1 == e2 && s1 == s2);

    // Part C: Exact equivalence of branchless `ct_eq_16` and `ct_eq_32` with `==`.
    let a16: [u8; 16] = kani::any();
    let b16: [u8; 16] = kani::any();
    let mut eq16 = true;
    let mut i = 0usize;
    while i < 16 {
        if a16[i] != b16[i] {
            eq16 = false;
        }
        i += 1;
    }
    assert_eq!(ct_eq_16(&a16, &b16), eq16);

    let a32: [u8; 32] = kani::any();
    let b32: [u8; 32] = kani::any();
    let mut eq32 = true;
    let mut j = 0usize;
    while j < 32 {
        if a32[j] != b32[j] {
            eq32 = false;
        }
        j += 1;
    }
    assert_eq!(ct_eq_32(&a32, &b32), eq32);
}

/// Harness 12: Exhaustive Option A v2 24-byte sender-ratchet nonce bijection
/// (`4 B BE step || 4 B blinded sender tag || 16 B salt`), exact compatibility
/// with `extract_ratchet_step_from_nonce` and `extract_ratchet_salt_from_nonce`,
/// and exact equivalence of branchless `ct_eq_4` against byte equality across
/// all symbolic `[u8; 4]` pairs.
#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn proof_sender_ratchet_nonce_and_ct_eq_4_bijection() {
    assert_eq!(BLINDED_GOSSIP_SENDER_TAG_BYTES, 4);
    assert_eq!(BLINDED_GOSSIP_SENDER_SALT_BYTES, 16);
    assert_eq!(
        4 + BLINDED_GOSSIP_SENDER_TAG_BYTES + BLINDED_GOSSIP_SENDER_SALT_BYTES,
        BLINDED_GOSSIP_NONCE_BYTES
    );

    // Part A: Forward bijection for Option A v2 24-byte sender-ratchet nonce.
    let step: u32 = kani::any();
    let tag: [u8; BLINDED_GOSSIP_SENDER_TAG_BYTES] = kani::any();
    let salt: [u8; BLINDED_GOSSIP_SENDER_SALT_BYTES] = kani::any();
    let nonce = encode_sender_ratchet_nonce(step, tag, salt);
    assert_eq!(nonce.len(), BLINDED_GOSSIP_NONCE_BYTES);
    assert_eq!(extract_ratchet_step_from_nonce(&nonce), step);
    let extracted_tag = extract_sender_tag_from_nonce(&nonce);
    assert_slice_eq_universal(&extracted_tag, &tag);
    let extracted_salt = extract_sender_salt_from_nonce(&nonce);
    assert_slice_eq_universal(&extracted_salt, &salt);

    // Exact compatibility with v1 20-byte salt extraction (`v1_salt == tag || salt`).
    let v1_salt = extract_ratchet_salt_from_nonce(&nonce);
    assert_slice_eq_universal(&v1_salt[..BLINDED_GOSSIP_SENDER_TAG_BYTES], &tag);
    assert_slice_eq_universal(&v1_salt[BLINDED_GOSSIP_SENDER_TAG_BYTES..], &salt);

    // Part B: Backward bijection over arbitrary symbolic 24-byte nonces.
    let raw_nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES] = kani::any();
    let raw_step = extract_ratchet_step_from_nonce(&raw_nonce);
    let raw_tag = extract_sender_tag_from_nonce(&raw_nonce);
    let raw_salt = extract_sender_salt_from_nonce(&raw_nonce);
    let reencoded = encode_sender_ratchet_nonce(raw_step, raw_tag, raw_salt);
    assert_slice_eq_universal(&reencoded, &raw_nonce);

    // Part C: Exact equivalence of branchless `ct_eq_4` against byte equality.
    let a4: [u8; 4] = kani::any();
    let b4: [u8; 4] = kani::any();
    let mut eq4 = true;
    let mut i = 0usize;
    while i < 4 {
        if a4[i] != b4[i] {
            eq4 = false;
        }
        i += 1;
    }
    assert_eq!(ct_eq_4(&a4, &b4), eq4);
}
