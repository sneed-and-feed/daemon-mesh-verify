//! Fixed-size 256-byte blinded gossip envelope framing, canonical zero-padding,
//! epoch AAD binding, constant-time tag comparison, and abstract primitive
//! seal/open helpers matching `EnvelopeSpec.lean`.

use std::error::Error;
use std::fmt;

/// Current wire version byte for `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_VERSION: u8 = 0x01;

/// Nonce byte length in `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_NONCE_BYTES: usize = 24;

/// Fixed padded ciphertext length in `BlindedEnvelopeFrame`.
pub const BLINDED_GOSSIP_CIPHERTEXT_BYTES: usize = 215;

/// Truncated MAC tag length in `BlindedEnvelopeFrame` (128-bit security).
pub const BLINDED_GOSSIP_TAG_BYTES: usize = 16;

/// Exact fixed on-wire byte length of every blinded gossip envelope:
/// `1 B version + 24 B nonce + 215 B padded ciphertext + 16 B MAC tag = 256 B`.
pub const BLINDED_GOSSIP_WIRE_BYTES: usize =
    1 + BLINDED_GOSSIP_NONCE_BYTES + BLINDED_GOSSIP_CIPHERTEXT_BYTES + BLINDED_GOSSIP_TAG_BYTES;

/// Maximum compact plaintext bytes carried inside the 215 B padded block (`1 B len + <= 214 B`).
pub const BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES: usize = BLINDED_GOSSIP_CIPHERTEXT_BYTES - 1;

/// Errors produced while framing, padding, or authenticating blinded gossip envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeCodecError {
    /// Wire buffer length does not equal `BLINDED_GOSSIP_WIRE_BYTES` (`256 B`).
    InvalidEnvelopeLength { len: usize },
    /// Wire version byte does not equal `BLINDED_GOSSIP_VERSION` (`0x01`).
    UnsupportedVersion(u8),
    /// Plaintext to pad was empty (`0 B`).
    EmptyPlaintext,
    /// Plaintext exceeded `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214 B`).
    PlaintextTooLarge { len: usize },
    /// Leading length byte inside padded block was `0` or `> 214`.
    InvalidPaddedLength { len: usize },
    /// A trailing padding byte after `1 + plain_len` was non-zero.
    NonZeroPadding { offset: usize, byte: u8 },
    /// Constant-time MAC verification failed (wrong key, wrong epoch AAD, or tampered frame).
    AuthenticationFailed,
}

impl fmt::Display for EnvelopeCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvelopeLength { len } => write!(
                f,
                "blinded gossip envelope length {len} does not match fixed {BLINDED_GOSSIP_WIRE_BYTES} B"
            ),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported blinded gossip envelope version 0x{v:02x}")
            }
            Self::EmptyPlaintext => f.write_str("blinded gossip plaintext cannot be empty"),
            Self::PlaintextTooLarge { len } => write!(
                f,
                "blinded gossip plaintext length {len} exceeds {BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES} B"
            ),
            Self::InvalidPaddedLength { len } => {
                write!(f, "invalid padded plaintext length {len}")
            }
            Self::NonZeroPadding { offset, byte } => {
                write!(f, "non-zero padding byte 0x{byte:02x} at offset {offset}")
            }
            Self::AuthenticationFailed => {
                f.write_str("blinded gossip envelope MAC authentication failed")
            }
        }
    }
}

impl Error for EnvelopeCodecError {}

/// Structural wire layout of a fixed-size 256-byte blinded gossip envelope:
/// `[version: 1 B][nonce: 24 B][ciphertext: 215 B][tag: 16 B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindedEnvelopeFrame {
    pub version: u8,
    pub nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    pub ciphertext: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    pub tag: [u8; BLINDED_GOSSIP_TAG_BYTES],
}

impl BlindedEnvelopeFrame {
    /// Serialize to the exact 256-byte on-wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BLINDED_GOSSIP_WIRE_BYTES] {
        let mut out = [0u8; BLINDED_GOSSIP_WIRE_BYTES];
        out[0] = self.version;
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        out[1..ct_start].copy_from_slice(&self.nonce);
        out[ct_start..tag_start].copy_from_slice(&self.ciphertext);
        out[tag_start..].copy_from_slice(&self.tag);
        out
    }

    /// Parse a raw 256-byte wire buffer into structural fields without authenticating.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, EnvelopeCodecError> {
        if raw.len() != BLINDED_GOSSIP_WIRE_BYTES {
            return Err(EnvelopeCodecError::InvalidEnvelopeLength { len: raw.len() });
        }
        let version = raw[0];
        if version != BLINDED_GOSSIP_VERSION {
            return Err(EnvelopeCodecError::UnsupportedVersion(version));
        }
        let mut nonce = [0u8; BLINDED_GOSSIP_NONCE_BYTES];
        let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        let ct_start = 1 + BLINDED_GOSSIP_NONCE_BYTES;
        let tag_start = ct_start + BLINDED_GOSSIP_CIPHERTEXT_BYTES;
        nonce.copy_from_slice(&raw[1..ct_start]);
        ciphertext.copy_from_slice(&raw[ct_start..tag_start]);
        tag.copy_from_slice(&raw[tag_start..]);
        Ok(Self {
            version,
            nonce,
            ciphertext,
            tag,
        })
    }
}

/// Canonical length-prefixed zero-padding into a fixed 215-byte plaintext block.
///
/// Rejects empty plaintexts and plaintexts longer than `BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES` (`214`).
pub fn pad_plaintext(
    plain: &[u8],
) -> Result<[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES], EnvelopeCodecError> {
    if plain.is_empty() {
        return Err(EnvelopeCodecError::EmptyPlaintext);
    }
    if plain.len() > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeCodecError::PlaintextTooLarge { len: plain.len() });
    }
    let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    out[0] = plain.len() as u8;
    out[1..1 + plain.len()].copy_from_slice(plain);
    Ok(out)
}

/// Canonical unpadding of a 215-byte plaintext block.
///
/// Rejects `len == 0`, `len > 214`, and any non-zero byte in `padded[1 + len..]`.
/// Scans the full padding region in constant time before returning any error.
pub fn unpad_plaintext(
    padded: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
) -> Result<&[u8], EnvelopeCodecError> {
    let plain_len = usize::from(padded[0]);
    if plain_len == 0 || plain_len > BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeCodecError::InvalidPaddedLength { len: plain_len });
    }
    let pad_start = 1 + plain_len;
    let mut bad_offset = 0usize;
    let mut bad_byte = 0u8;
    let mut offset = 1usize;
    while offset < BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        if offset >= pad_start && padded[offset] != 0 && bad_offset == 0 {
            bad_offset = offset;
            bad_byte = padded[offset];
        }
        offset += 1;
    }
    if bad_offset != 0 {
        return Err(EnvelopeCodecError::NonZeroPadding {
            offset: bad_offset,
            byte: bad_byte,
        });
    }
    Ok(&padded[1..pad_start])
}

/// Canonical 8-byte little-endian Associated Authenticated Data (AAD) binding `sealed_root_epoch`.
#[must_use]
pub const fn epoch_aad_bytes(sealed_root_epoch: u64) -> [u8; 8] {
    sealed_root_epoch.to_le_bytes()
}

/// Constant-time equality comparison for 16-byte MAC tags.
#[must_use]
pub fn ct_eq_16(a: &[u8; BLINDED_GOSSIP_TAG_BYTES], b: &[u8; BLINDED_GOSSIP_TAG_BYTES]) -> bool {
    let mut diff = 0u8;
    for i in 0..BLINDED_GOSSIP_TAG_BYTES {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Seal a pre-padded 215-byte block into a 256-byte `BlindedEnvelopeFrame` using
/// abstract stream-cipher and epoch-AAD-bound MAC primitives.
///
/// Useful for differential testing of corrupted padding blocks against `EnvelopeSpec.lean`.
#[must_use]
pub fn seal_padded_with_primitives<FStream, FMac>(
    nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    sealed_root_epoch: u64,
    padded: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    keystream_fn: FStream,
    mac_fn: FMac,
) -> BlindedEnvelopeFrame
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let version = BLINDED_GOSSIP_VERSION;
    let stream = keystream_fn(version, &nonce);
    let mut ciphertext = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        ciphertext[i] = padded[i] ^ stream[i];
    }
    let aad = epoch_aad_bytes(sealed_root_epoch);
    let tag = mac_fn(version, &nonce, &aad, &ciphertext);
    BlindedEnvelopeFrame {
        version,
        nonce,
        ciphertext,
        tag,
    }
}

/// Pad and seal `plain` into a 256-byte `BlindedEnvelopeFrame` using caller-supplied
/// stream-cipher and epoch-AAD-bound MAC primitives (Encrypt-then-MAC).
pub fn seal_with_primitives<FStream, FMac>(
    nonce: [u8; BLINDED_GOSSIP_NONCE_BYTES],
    sealed_root_epoch: u64,
    plain: &[u8],
    keystream_fn: FStream,
    mac_fn: FMac,
) -> Result<BlindedEnvelopeFrame, EnvelopeCodecError>
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let padded = pad_plaintext(plain)?;
    Ok(seal_padded_with_primitives(
        nonce,
        sealed_root_epoch,
        &padded,
        keystream_fn,
        mac_fn,
    ))
}

/// Authenticate and open a raw 256-byte envelope using caller-supplied stream-cipher
/// and epoch-AAD-bound MAC primitives, verifying MAC in constant time BEFORE decrypting
/// and checking canonical zero padding.
pub fn open_with_primitives<FStream, FMac>(
    raw: &[u8],
    expected_root_epoch: u64,
    keystream_fn: FStream,
    mac_fn: FMac,
) -> Result<Vec<u8>, EnvelopeCodecError>
where
    FStream: FnOnce(u8, &[u8; BLINDED_GOSSIP_NONCE_BYTES]) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    FMac: FnOnce(
        u8,
        &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        &[u8; 8],
        &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES],
{
    let frame = BlindedEnvelopeFrame::from_bytes(raw)?;
    let aad = epoch_aad_bytes(expected_root_epoch);
    let expected_tag = mac_fn(frame.version, &frame.nonce, &aad, &frame.ciphertext);
    if !ct_eq_16(&expected_tag, &frame.tag) {
        return Err(EnvelopeCodecError::AuthenticationFailed);
    }

    let stream = keystream_fn(frame.version, &frame.nonce);
    let mut padded = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
    for i in 0..BLINDED_GOSSIP_CIPHERTEXT_BYTES {
        padded[i] = frame.ciphertext[i] ^ stream[i];
    }

    let plain = unpad_plaintext(&padded)?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn test_keystream(
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
    ) -> [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] {
        let mut out = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = version
                .wrapping_add(nonce[i % BLINDED_GOSSIP_NONCE_BYTES])
                .wrapping_mul((i as u8).wrapping_add(1));
        }
        out
    }

    fn test_mac(
        version: u8,
        nonce: &[u8; BLINDED_GOSSIP_NONCE_BYTES],
        aad: &[u8; 8],
        ct: &[u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
    ) -> [u8; BLINDED_GOSSIP_TAG_BYTES] {
        let mut tag = [0u8; BLINDED_GOSSIP_TAG_BYTES];
        for i in 0..BLINDED_GOSSIP_TAG_BYTES {
            let mut acc = version.wrapping_add(i as u8);
            acc ^= nonce[i % BLINDED_GOSSIP_NONCE_BYTES];
            acc ^= aad[i % 8];
            for (j, &b) in ct.iter().enumerate() {
                acc = acc.wrapping_add(b.rotate_left(((i + j) % 8) as u32));
            }
            tag[i] = acc;
        }
        tag
    }

    #[test]
    fn frame_roundtrip_and_validation() {
        let frame = BlindedEnvelopeFrame {
            version: BLINDED_GOSSIP_VERSION,
            nonce: [0x11; BLINDED_GOSSIP_NONCE_BYTES],
            ciphertext: [0x22; BLINDED_GOSSIP_CIPHERTEXT_BYTES],
            tag: [0x33; BLINDED_GOSSIP_TAG_BYTES],
        };
        let wire = frame.to_bytes();
        assert_eq!(wire.len(), BLINDED_GOSSIP_WIRE_BYTES);
        assert_eq!(BlindedEnvelopeFrame::from_bytes(&wire), Ok(frame));

        let mut bad_ver = wire;
        bad_ver[0] = 0x02;
        assert_eq!(
            BlindedEnvelopeFrame::from_bytes(&bad_ver),
            Err(EnvelopeCodecError::UnsupportedVersion(0x02))
        );
        assert_eq!(
            BlindedEnvelopeFrame::from_bytes(&wire[..255]),
            Err(EnvelopeCodecError::InvalidEnvelopeLength { len: 255 })
        );
    }

    #[test]
    fn pad_and_unpad_reject_invalid_cases() {
        assert_eq!(pad_plaintext(&[]), Err(EnvelopeCodecError::EmptyPlaintext));
        assert_eq!(
            pad_plaintext(&[0u8; BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1]),
            Err(EnvelopeCodecError::PlaintextTooLarge {
                len: BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES + 1
            })
        );

        let mut padded = pad_plaintext(b"hello").expect("pad");
        assert_eq!(unpad_plaintext(&padded), Ok(b"hello".as_slice()));

        padded[10] = 0xFF;
        assert_eq!(
            unpad_plaintext(&padded),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 10,
                byte: 0xFF
            })
        );

        let zero_len = [0u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES];
        assert_eq!(
            unpad_plaintext(&zero_len),
            Err(EnvelopeCodecError::InvalidPaddedLength { len: 0 })
        );
    }

    #[test]
    fn abstract_primitives_enforce_epoch_aad_and_padding() {
        let nonce = [0x42u8; BLINDED_GOSSIP_NONCE_BYTES];
        let env = seal_with_primitives(nonce, 5, b"delta-payload", test_keystream, test_mac)
            .expect("seal");
        let wire = env.to_bytes();
        assert_eq!(wire.len(), 256);

        let opened = open_with_primitives(&wire, 5, test_keystream, test_mac).expect("open");
        assert_eq!(opened, b"delta-payload");

        // Mismatched epoch AAD must fail authentication.
        assert_eq!(
            open_with_primitives(&wire, 6, test_keystream, test_mac),
            Err(EnvelopeCodecError::AuthenticationFailed)
        );

        // Corrupted padding byte sealed under valid MAC must fail unpadding.
        let mut padded = pad_plaintext(b"abc").expect("pad");
        padded[200] = 0x77;
        let bad_env = seal_padded_with_primitives(nonce, 5, &padded, test_keystream, test_mac);
        assert_eq!(
            open_with_primitives(&bad_env.to_bytes(), 5, test_keystream, test_mac),
            Err(EnvelopeCodecError::NonZeroPadding {
                offset: 200,
                byte: 0x77
            })
        );
    }

    proptest! {
        #[test]
        fn prop_pad_unpad_roundtrip(plain in prop::collection::vec(any::<u8>(), 1..=BLINDED_GOSSIP_MAX_PLAINTEXT_BYTES)) {
            let padded = pad_plaintext(&plain).expect("pad");
            let recovered = unpad_plaintext(&padded).expect("unpad");
            prop_assert_eq!(recovered, plain.as_slice());
        }

        #[test]
        fn prop_unpad_pad_partial_bijection(
            raw in prop::collection::vec(any::<u8>(), BLINDED_GOSSIP_CIPHERTEXT_BYTES)
        ) {
            let padded: [u8; BLINDED_GOSSIP_CIPHERTEXT_BYTES] =
                raw.try_into().expect("exact length 215");
            if let Ok(plain) = unpad_plaintext(&padded) {
                let repadded = pad_plaintext(plain).expect("repad");
                prop_assert_eq!(repadded, padded);
            }
        }

        #[test]
        fn prop_ct_eq_16_matches_slice_eq(a in any::<[u8; 16]>(), b in any::<[u8; 16]>()) {
            prop_assert_eq!(ct_eq_16(&a, &b), a == b);
        }
    }
}
