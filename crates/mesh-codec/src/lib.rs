#![forbid(unsafe_code)]
//! Zero-dependency canonical wire codecs, uniform fixed-cell framing, blinded
//! gossip envelope framing, and pure deterministic session automata.
//!
//! Designed for exhaustive bit-vector verification under Kani (Gate 4c) and
//! strict-isolation Miri checking (Gate 4b), and re-exported by `mesh-iroh`
//! and `sim-eval`.

pub mod envelope;
pub mod gossip_codec;
pub mod leb128;
pub mod session;
pub mod wire_cell;

#[cfg(kani)]
mod kani_proofs;

pub use envelope::{
    BLINDED_GOSSIP_CIPHERTEXT_BYTES, BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES,
    BLINDED_GOSSIP_NONCE_BYTES, BLINDED_GOSSIP_RATCHET_AAD_BYTES,
    BLINDED_GOSSIP_RATCHET_SALT_BYTES, BLINDED_GOSSIP_SENDER_SALT_BYTES,
    BLINDED_GOSSIP_SENDER_TAG_BYTES, BLINDED_GOSSIP_TAG_BYTES, BLINDED_GOSSIP_VERSION,
    BLINDED_GOSSIP_WIRE_BYTES, BlindedEnvelopeFrame, EnvelopeCodecError, ct_eq_4, ct_eq_16,
    ct_eq_32, encode_ratchet_nonce, encode_sender_ratchet_nonce, epoch_aad_bytes,
    epoch_step_aad_bytes, extract_ratchet_salt_from_nonce, extract_ratchet_step_from_nonce,
    extract_sender_salt_from_nonce, extract_sender_tag_from_nonce, open_with_primitives,
    pad_plaintext, seal_padded_with_primitives, seal_with_primitives, unpad_plaintext,
};
pub use gossip_codec::{
    CID_ANNOUNCE_KIND_FAULT, CID_ANNOUNCE_KIND_GOSSIP_REKEY, CID_ANNOUNCE_KIND_KEY_ROTATION,
    CID_ANNOUNCE_KIND_MAX, CID_ANNOUNCE_KIND_MIN, CID_ANNOUNCE_KIND_RECOVERY_VETO,
    CID_ANNOUNCE_KIND_REVOCATION, CID_ANNOUNCE_KIND_ROOT_FAULT, CID_ANNOUNCE_KIND_ROOT_MANIFEST,
    CompactGossipDelta, CompactGossipDeltaBorrowed, DELTA_TAG_CID_ANNOUNCE, DELTA_TAG_FAULT,
    DELTA_TAG_RECOVERY_VETO, DELTA_TAG_REVOCATION, DELTA_TAG_ROOT_FAULT, DELTA_TAG_ROTATION,
    GossipCodecError,
};
pub use leb128::{
    Leb128Error, MAX_LEB128_U64_BYTES, decode_u64_leb128, encode_u64_leb128,
    encode_u64_leb128_array,
};
pub use session::{
    AuthSessionEvent, AuthSessionMachine, AuthSessionOutput, AuthSessionState, ByteCidAuthSession,
    U64AuthSession, WitnessOutcome, WitnessSessionEvent, WitnessSessionMachine,
    WitnessSessionState,
};
pub use wire_cell::{
    CELL_COLD_BYTES, CELL_MAX_BYTES, CELL_PQ_COLD_BYTES, CELL_PQ_MAX_BYTES, CELL_PQ_WARM_BYTES,
    CELL_WARM_BYTES, FRAME_HEADER_BYTES, InvokeMetaWire, MAX_FRAME_BYTES, TAG_COLD_BUNDLE,
    TAG_HYDRATE_BLOBS, TAG_NEED_CID_RESPONSE, TAG_POLICY_RECEIPT, TAG_WARM_BUNDLE, TierTag,
    WireCodecError, WireProfile, encode_padded_tagged_frame,
    encode_padded_tagged_frame_into_with_profile, encode_padded_tagged_frame_with_profile,
    encode_raw_tagged_frame, expected_padded_frame_len, expected_padded_frame_len_for_profile,
    select_cell_size, select_cell_size_for_profile, split_padded_tagged_frame,
    split_padded_tagged_frame_with_profile, split_raw_tagged_frame,
};
