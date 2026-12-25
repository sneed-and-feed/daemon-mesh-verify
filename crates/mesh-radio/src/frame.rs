//! Low-MTU packet-radio framing, CRC-16/CCITT-FALSE integrity checking, and bounded
//! fragmentation for off-grid radio transports (`MeshtasticLoRa237`, `Reticulum500`,
//! `BleL2cap640`).
//!
//! Wire header layout (**9 bytes**, big-endian):
//! ```text
//! [magic: 1 B (0xD1)]
//! [kind: 1 B (RadioPayloadKind)]
//! [msg_id: 2 B BE]
//! [frag_idx_4b | frag_total_4b: 1 B]
//! [payload_len: 2 B BE]
//! [crc16_ccitt: 2 B BE]  // CRC-16/CCITT-FALSE over header[0..7] || payload
//! ```

use serde::{Deserialize, Serialize};

use crate::RadioError;

/// Leading magic byte identifying a `mesh-radio` packet-radio fragment.
pub const RADIO_FRAME_MAGIC: u8 = 0xD1;

/// Fixed 9-byte packet-radio fragment header:
/// `[magic: 1 B][kind: 1 B][msg_id: 2 B BE][frag_idx_4b | frag_total_4b: 1 B][payload_len: 2 B BE][crc16_ccitt: 2 B BE]`.
pub const RADIO_HEADER_BYTES: usize = 9;

/// Strict upper bound on fragments per radio message (fits in 4-bit nibble `1..=8`).
pub const MAX_RADIO_FRAGMENTS: usize = 8;

/// Strict upper bound on classic reassembled message size across low-MTU radio profiles (`1280 B`).
pub const MAX_RADIO_MESSAGE_BYTES: usize = 1280;

/// Payloads exceeding `2048 B` (such as `8192 B` Post-Quantum cells) fail closed with
/// [`RadioError::PostQuantumUnsupportedOnLowMtu`] on low-MTU radio profiles.
pub const PQ_OVERSIZED_THRESHOLD_BYTES: usize = 2048;

/// Supported low-MTU packet-radio / short-range link profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RadioMtuProfile {
    /// Meshtastic / LoRa 237-byte application MTU (`228 B` fragment payload -> 2 frags for `256 B`
    /// gossip, 3 frags for `640 B` warm auth cell).
    MeshtasticLoRa237,
    /// Reticulum 500-byte MTU (`491 B` fragment payload -> 1 frag for `256 B` gossip, 2 frags for
    /// `640 B` warm auth cell).
    Reticulum500,
    /// BLE L2CAP 640-byte MTU (`631 B` fragment payload -> 1 frag for `256 B` gossip, 2 frags for
    /// `640 B` warm auth cell).
    BleL2cap640,
}

impl RadioMtuProfile {
    /// Maximum on-air packet size (including the 9-byte radio header) in bytes.
    #[must_use]
    pub const fn max_packet_bytes(self) -> usize {
        match self {
            Self::MeshtasticLoRa237 => 237,
            Self::Reticulum500 => 500,
            Self::BleL2cap640 => 640,
        }
    }

    /// Maximum payload bytes carried inside a single fragment (`max_packet_bytes - 9`).
    #[must_use]
    pub const fn max_fragment_payload_bytes(self) -> usize {
        self.max_packet_bytes() - RADIO_HEADER_BYTES
    }

    /// Maximum supported reassembled classic message size in bytes (`1280 B`).
    #[must_use]
    pub const fn max_message_bytes(self) -> usize {
        MAX_RADIO_MESSAGE_BYTES
    }

    /// Canonical transport-medium label projected into `AppPolicyContext::transport_medium`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeshtasticLoRa237 => "meshtastic-lora-237",
            Self::Reticulum500 => "reticulum-500",
            Self::BleL2cap640 => "ble-l2cap-640",
        }
    }
}

/// Discriminator identifying the higher-layer protocol payload carried in radio fragments.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RadioPayloadKind {
    /// Fixed 256-byte `BlindedGossipEnvelope` (revocation/fault/rotation anti-entropy).
    Gossip256 = 1,
    /// Classic 640-byte (or 1280-byte cold) `WireProfile::ClassicBle` auth invocation cell.
    AuthCell640 = 2,
    /// Classic 640-byte `WireProfile::ClassicBle` `PolicyReceipt` response cell.
    AuthReceipt640 = 3,
    /// DAG-CBOR encoded K-of-N `OracleQuorumReport`.
    OracleReport = 4,
}

impl RadioPayloadKind {
    /// Decode a 1-byte wire discriminator into a [`RadioPayloadKind`].
    pub const fn from_u8(byte: u8) -> Result<Self, RadioError> {
        match byte {
            1 => Ok(Self::Gossip256),
            2 => Ok(Self::AuthCell640),
            3 => Ok(Self::AuthReceipt640),
            4 => Ok(Self::OracleReport),
            other => Err(RadioError::UnknownPayloadKind(other)),
        }
    }
}

/// Verified, CRC-checked packet-radio fragment parsed from raw on-air bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioFragment {
    pub kind: RadioPayloadKind,
    pub msg_id: u16,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub payload: Vec<u8>,
    pub crc16: u16,
}

/// Compute pure-Rust CRC-16/CCITT-FALSE (polynomial `0x1021`, initial value `0xFFFF`,
/// no reflection, XOR-out `0x0000`).
#[must_use]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    crc16_ccitt_update(0xFFFF, data)
}

#[inline]
const fn crc16_ccitt_step_bit(crc: u16) -> u16 {
    if (crc & 0x8000) != 0 {
        (crc << 1) ^ 0x1021
    } else {
        crc << 1
    }
}

fn crc16_ccitt_update(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
        crc = crc16_ccitt_step_bit(crc);
    }
    crc
}

fn crc16_ccitt_header_and_payload(header_prefix: &[u8; 7], payload: &[u8]) -> u16 {
    let crc = crc16_ccitt_update(0xFFFF, header_prefix);
    crc16_ccitt_update(crc, payload)
}

/// Zero-allocation parsed view of a verified packet-radio fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BorrowedRadioFragment<'a> {
    pub kind: RadioPayloadKind,
    pub msg_id: u16,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub payload: &'a [u8],
    pub crc16: u16,
}

/// Zero-allocation `Copy` error enum returned by [`parse_fragment_borrowed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameParseErr {
    FrameTooShort {
        len: usize,
        min: usize,
    },
    MtuExceeded {
        profile: RadioMtuProfile,
        len: usize,
        mtu: usize,
    },
    InvalidMagic(u8),
    UnknownPayloadKind(u8),
    InvalidFragmentHeader {
        frag_idx: u8,
        frag_total: u8,
    },
    PayloadLengthMismatch {
        declared: usize,
        actual: usize,
    },
    CrcMismatch {
        expected: u16,
        computed: u16,
    },
}

impl From<FrameParseErr> for RadioError {
    fn from(err: FrameParseErr) -> Self {
        match err {
            FrameParseErr::FrameTooShort { len, min } => Self::FrameTooShort { len, min },
            FrameParseErr::MtuExceeded { profile, len, mtu } => {
                Self::MtuExceeded { profile, len, mtu }
            }
            FrameParseErr::InvalidMagic(b) => Self::InvalidMagic(b),
            FrameParseErr::UnknownPayloadKind(b) => Self::UnknownPayloadKind(b),
            FrameParseErr::InvalidFragmentHeader {
                frag_idx,
                frag_total,
            } => Self::InvalidFragmentHeader {
                frag_idx,
                frag_total,
            },
            FrameParseErr::PayloadLengthMismatch { declared, actual } => {
                Self::PayloadLengthMismatch { declared, actual }
            }
            FrameParseErr::CrcMismatch { expected, computed } => {
                Self::CrcMismatch { expected, computed }
            }
        }
    }
}

/// Encode a single packet-radio fragment directly into caller-owned buffer `out` with zero heap
/// allocations, returning total bytes written (`RADIO_HEADER_BYTES + chunk.len()`).
pub(crate) fn encode_fragment_into_slice(
    profile: RadioMtuProfile,
    kind: RadioPayloadKind,
    msg_id: u16,
    frag_idx: u8,
    frag_total: u8,
    chunk: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if chunk.is_empty()
        || chunk.len() > profile.max_fragment_payload_bytes()
        || frag_total == 0
        || usize::from(frag_total) > MAX_RADIO_FRAGMENTS
        || frag_idx >= frag_total
    {
        return None;
    }
    let total_len = RADIO_HEADER_BYTES.checked_add(chunk.len())?;
    if total_len > profile.max_packet_bytes() || out.len() < total_len {
        return None;
    }

    let packed_frag = (frag_idx << 4) | (frag_total & 0x0F);
    let msg_id_be = msg_id.to_be_bytes();
    let len_be = (chunk.len() as u16).to_be_bytes();
    let header_prefix = [
        RADIO_FRAME_MAGIC,
        kind as u8,
        msg_id_be[0],
        msg_id_be[1],
        packed_frag,
        len_be[0],
        len_be[1],
    ];
    let crc = crc16_ccitt_header_and_payload(&header_prefix, chunk);
    let crc_be = crc.to_be_bytes();

    out[..7].copy_from_slice(&header_prefix);
    out[7..9].copy_from_slice(&crc_be);
    out[RADIO_HEADER_BYTES..total_len].copy_from_slice(chunk);
    Some(total_len)
}

/// Fragment `payload` into bounded CRC-protected packet-radio frames fitting strictly within
/// `profile.max_packet_bytes()`.
///
/// Rejects empty payloads, fails closed with [`RadioError::PostQuantumUnsupportedOnLowMtu`] on
/// oversized PQ payloads (`> 2048 B`), rejects payloads exceeding `profile.max_message_bytes()`,
/// and enforces `frag_total <= MAX_RADIO_FRAGMENTS`.
pub fn fragment_payload(
    profile: RadioMtuProfile,
    kind: RadioPayloadKind,
    msg_id: u16,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>, RadioError> {
    if payload.is_empty() {
        return Err(RadioError::EmptyPayload);
    }
    if payload.len() > PQ_OVERSIZED_THRESHOLD_BYTES {
        return Err(RadioError::PostQuantumUnsupportedOnLowMtu {
            profile,
            size: payload.len(),
            limit: profile.max_message_bytes(),
        });
    }
    if payload.len() > profile.max_message_bytes() {
        return Err(RadioError::PayloadTooLarge {
            profile,
            size: payload.len(),
            limit: profile.max_message_bytes(),
        });
    }

    let max_chunk = profile.max_fragment_payload_bytes();
    let frag_total = payload.len().div_ceil(max_chunk);
    if frag_total == 0 || frag_total > MAX_RADIO_FRAGMENTS {
        return Err(RadioError::TooManyFragments { count: frag_total });
    }

    let frag_total_u8 = frag_total as u8;
    let mut frames = Vec::with_capacity(frag_total);

    for (idx, chunk) in payload.chunks(max_chunk).enumerate() {
        let mut frame = vec![0u8; RADIO_HEADER_BYTES + chunk.len()];
        let written = encode_fragment_into_slice(
            profile,
            kind,
            msg_id,
            idx as u8,
            frag_total_u8,
            chunk,
            &mut frame,
        )
        .expect("validated radio fragment fits within profile MTU");
        debug_assert_eq!(written, frame.len());
        debug_assert!(frame.len() <= profile.max_packet_bytes());
        frames.push(frame);
    }

    Ok(frames)
}

/// Zero-allocation validation of MTU bounds, magic, payload kind, fragment indices,
/// payload length, and CRC-16/CCITT over `raw`.
pub(crate) fn parse_fragment_borrowed(
    raw: &[u8],
    profile: RadioMtuProfile,
) -> Result<BorrowedRadioFragment<'_>, FrameParseErr> {
    if raw.len() < RADIO_HEADER_BYTES {
        return Err(FrameParseErr::FrameTooShort {
            len: raw.len(),
            min: RADIO_HEADER_BYTES,
        });
    }
    if raw.len() > profile.max_packet_bytes() {
        return Err(FrameParseErr::MtuExceeded {
            profile,
            len: raw.len(),
            mtu: profile.max_packet_bytes(),
        });
    }
    if raw[0] != RADIO_FRAME_MAGIC {
        return Err(FrameParseErr::InvalidMagic(raw[0]));
    }

    let kind = match raw[1] {
        1 => RadioPayloadKind::Gossip256,
        2 => RadioPayloadKind::AuthCell640,
        3 => RadioPayloadKind::AuthReceipt640,
        4 => RadioPayloadKind::OracleReport,
        other => return Err(FrameParseErr::UnknownPayloadKind(other)),
    };
    let msg_id = u16::from_be_bytes([raw[2], raw[3]]);
    let frag_idx = (raw[4] >> 4) & 0x0F;
    let frag_total = raw[4] & 0x0F;
    if frag_total == 0 || usize::from(frag_total) > MAX_RADIO_FRAGMENTS || frag_idx >= frag_total {
        return Err(FrameParseErr::InvalidFragmentHeader {
            frag_idx,
            frag_total,
        });
    }

    let declared_len = usize::from(u16::from_be_bytes([raw[5], raw[6]]));
    let payload_slice = &raw[RADIO_HEADER_BYTES..];
    if declared_len == 0 || declared_len != payload_slice.len() {
        return Err(FrameParseErr::PayloadLengthMismatch {
            declared: declared_len,
            actual: payload_slice.len(),
        });
    }
    if declared_len > profile.max_fragment_payload_bytes() {
        return Err(FrameParseErr::MtuExceeded {
            profile,
            len: raw.len(),
            mtu: profile.max_packet_bytes(),
        });
    }

    let expected_crc = u16::from_be_bytes([raw[7], raw[8]]);
    let header_prefix: [u8; 7] = [raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6]];
    let computed_crc = crc16_ccitt_header_and_payload(&header_prefix, payload_slice);
    if computed_crc != expected_crc {
        return Err(FrameParseErr::CrcMismatch {
            expected: expected_crc,
            computed: computed_crc,
        });
    }

    Ok(BorrowedRadioFragment {
        kind,
        msg_id,
        frag_idx,
        frag_total,
        payload: payload_slice,
        crc16: expected_crc,
    })
}

/// Validate MTU bounds, magic, payload kind, fragment indices, payload length, and CRC-16/CCITT
/// over `raw` before returning a parsed [`RadioFragment`].
pub fn parse_fragment(raw: &[u8], profile: RadioMtuProfile) -> Result<RadioFragment, RadioError> {
    let borrowed = parse_fragment_borrowed(raw, profile)?;
    Ok(RadioFragment {
        kind: borrowed.kind,
        msg_id: borrowed.msg_id,
        frag_idx: borrowed.frag_idx,
        frag_total: borrowed.frag_total,
        payload: borrowed.payload.to_vec(),
        crc16: borrowed.crc16,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_ccitt_matches_standard_check_vector() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);
        assert_eq!(crc16_ccitt(b""), 0xFFFF);
    }

    #[test]
    fn meshtastic_reticulum_and_ble_mtu_fragment_counts_and_bounds() {
        let gossip_256 = vec![0xA5u8; 256];
        let auth_640 = vec![0x5Au8; 640];
        let cold_1280 = vec![0x3Cu8; 1280];

        // MeshtasticLoRa237: 228 B/frag -> 2 frags (256 B), 3 frags (640 B), 6 frags (1280 B).
        let lora_gossip = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::Gossip256,
            1,
            &gossip_256,
        )
        .expect("lora 256 B");
        assert_eq!(lora_gossip.len(), 2);
        assert!(lora_gossip.iter().all(|f| f.len() <= 237));

        let lora_auth = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::AuthCell640,
            2,
            &auth_640,
        )
        .expect("lora 640 B");
        assert_eq!(lora_auth.len(), 3);
        assert!(lora_auth.iter().all(|f| f.len() <= 237));

        let lora_cold = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::AuthCell640,
            3,
            &cold_1280,
        )
        .expect("lora 1280 B");
        assert_eq!(lora_cold.len(), 6);
        assert!(lora_cold.iter().all(|f| f.len() <= 237));

        // Reticulum500: 491 B/frag -> 1 frag (256 B), 2 frags (640 B), 3 frags (1280 B).
        let ret_gossip = fragment_payload(
            RadioMtuProfile::Reticulum500,
            RadioPayloadKind::Gossip256,
            4,
            &gossip_256,
        )
        .expect("reticulum 256 B");
        assert_eq!(ret_gossip.len(), 1);
        assert!(ret_gossip[0].len() <= 500);

        let ret_auth = fragment_payload(
            RadioMtuProfile::Reticulum500,
            RadioPayloadKind::AuthCell640,
            5,
            &auth_640,
        )
        .expect("reticulum 640 B");
        assert_eq!(ret_auth.len(), 2);
        assert!(ret_auth.iter().all(|f| f.len() <= 500));

        // BleL2cap640: 631 B/frag -> 1 frag (256 B), 2 frags (640 B).
        let ble_gossip = fragment_payload(
            RadioMtuProfile::BleL2cap640,
            RadioPayloadKind::Gossip256,
            6,
            &gossip_256,
        )
        .expect("ble 256 B");
        assert_eq!(ble_gossip.len(), 1);
        assert!(ble_gossip[0].len() <= 640);

        let ble_auth = fragment_payload(
            RadioMtuProfile::BleL2cap640,
            RadioPayloadKind::AuthCell640,
            7,
            &auth_640,
        )
        .expect("ble 640 B");
        assert_eq!(ble_auth.len(), 2);
        assert!(ble_auth.iter().all(|f| f.len() <= 640));

        // Round-trip parse_fragment for every fragment.
        for (idx, raw) in lora_auth.iter().enumerate() {
            let parsed = parse_fragment(raw, RadioMtuProfile::MeshtasticLoRa237).expect("parse");
            assert_eq!(parsed.kind, RadioPayloadKind::AuthCell640);
            assert_eq!(parsed.msg_id, 2);
            assert_eq!(parsed.frag_idx as usize, idx);
            assert_eq!(parsed.frag_total, 3);
        }
    }

    #[test]
    fn rejects_pq_8192b_payload_and_crc_bit_flips_fail_closed() {
        let pq_8192 = vec![0x42u8; 8192];
        for profile in [
            RadioMtuProfile::MeshtasticLoRa237,
            RadioMtuProfile::Reticulum500,
            RadioMtuProfile::BleL2cap640,
        ] {
            let err = fragment_payload(profile, RadioPayloadKind::AuthCell640, 10, &pq_8192)
                .expect_err("PQ 8192 B must fail closed on low-MTU radio");
            assert!(matches!(
                err,
                RadioError::PostQuantumUnsupportedOnLowMtu {
                    size: 8192,
                    limit: 1280,
                    ..
                }
            ));
        }

        // Empty payload rejected.
        assert!(matches!(
            fragment_payload(
                RadioMtuProfile::MeshtasticLoRa237,
                RadioPayloadKind::Gossip256,
                11,
                &[],
            ),
            Err(RadioError::EmptyPayload)
        ));

        // Single-bit flip in payload or header fails CRC-16 check.
        let mut frags = fragment_payload(
            RadioMtuProfile::MeshtasticLoRa237,
            RadioPayloadKind::Gossip256,
            12,
            &vec![0x11u8; 256],
        )
        .expect("fragment");
        let mut flipped_payload = frags[0].clone();
        flipped_payload[RADIO_HEADER_BYTES + 10] ^= 0x01;
        assert!(matches!(
            parse_fragment(&flipped_payload, RadioMtuProfile::MeshtasticLoRa237),
            Err(RadioError::CrcMismatch { .. })
        ));

        frags[0][2] ^= 0x80; // flip bit in msg_id header
        assert!(matches!(
            parse_fragment(&frags[0], RadioMtuProfile::MeshtasticLoRa237),
            Err(RadioError::CrcMismatch { .. })
        ));
    }
}
